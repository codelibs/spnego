package org.codelibs.spnego;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.io.IOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;

import javax.security.auth.login.Configuration;

import org.apache.kerby.kerberos.kerb.server.SimpleKdcServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Basic authentication against real KDCs: the one holding the server's key, and another one
 * answering for the same realm without it.
 */
@DisplayName("Basic authentication verifies the KDC with the server's key")
class SpnegoBasicKdcVerificationTest {

    private static final String REALM = "EXAMPLE.TEST";

    private static final String SERVICE = "HTTP/localhost@" + REALM;

    private static final String SERVICE_ACCOUNT = "svcweb@" + REALM;

    private static final String SERVICE_ACCOUNT_PASSWORD = "service-account-password";

    private static final String PASSWORD = "password-known-to-the-kdc";

    private static final String OTHER_PASSWORD = "password-known-to-the-other-kdc";

    @TempDir
    static Path dir;

    private static SimpleKdcServer kdc;

    private static SimpleKdcServer otherKdc;

    private static Path krb5Conf;

    private static Path otherKrb5Conf;

    private static Path loginConf;

    private static String savedKrb5Conf;

    private static String savedLoginConf;

    @BeforeAll
    static void startKdcs() throws Exception {
        savedKrb5Conf = System.getProperty("java.security.krb5.conf");
        savedLoginConf = System.getProperty("java.security.auth.login.config");

        final File keytab = dir.resolve("service.keytab").toFile();
        final int port = freePort();
        kdc = newKdc("kdc", port);
        kdc.createPrincipal("alice@" + REALM, PASSWORD);
        kdc.createPrincipal(SERVICE_ACCOUNT, SERVICE_ACCOUNT_PASSWORD);
        kdc.createPrincipal(SERVICE);
        kdc.exportPrincipal(SERVICE, keytab);
        kdc.start();

        final int otherPort = freePort();
        otherKdc = newKdc("other-kdc", otherPort);
        otherKdc.createPrincipal("alice@" + REALM, OTHER_PASSWORD);
        otherKdc.createPrincipal(SERVICE);
        otherKdc.createPrincipal(SERVICE_ACCOUNT, "another-service-account-password");
        otherKdc.start();

        krb5Conf = writeKrb5Conf("krb5.conf", port);
        otherKrb5Conf = writeKrb5Conf("other-krb5.conf", otherPort);

        loginConf = dir.resolve("login.conf");
        Files.write(loginConf,
                ("spnego-client {\n  com.sun.security.auth.module.Krb5LoginModule required;\n};\n"
                        + "keytab-server {\n  com.sun.security.auth.module.Krb5LoginModule required storeKey=true useKeyTab=true"
                        + " isInitiator=false keyTab=\"" + keytab.toURI() + "\" principal=\"" + SERVICE + "\";\n};\n"
                        + "password-server {\n  com.sun.security.auth.module.Krb5LoginModule required storeKey=true;\n};\n")
                        .getBytes(StandardCharsets.UTF_8));
    }

    @AfterAll
    static void stopKdcs() throws Exception {
        if (kdc != null) {
            kdc.stop();
        }
        if (otherKdc != null) {
            otherKdc.stop();
        }
        restore("java.security.krb5.conf", savedKrb5Conf);
        restore("java.security.auth.login.config", savedLoginConf);
        Configuration.getConfiguration().refresh();
    }

    @Test
    @DisplayName("a password the server's KDC accepts signs the user in (keytab)")
    void passwordAcceptedByTheServersKdc() throws Exception {
        final SpnegoAuthenticator authenticator = newAuthenticator(krb5Conf, "keytab-server", "", "");
        try {
            final HttpServletResponse response = mock(HttpServletResponse.class);

            final SpnegoPrincipal principal =
                    authenticator.authenticate(basicRequest("EXAMPLE\\alice", PASSWORD), new SpnegoHttpServletResponse(response));

            // the domain prefix is dropped and the realm of the server is appended
            assertEquals("alice@" + REALM, principal.getName());
        } finally {
            authenticator.dispose();
        }
    }

    @Test
    @DisplayName("a password only a KDC without the server's key accepts is refused (keytab)")
    void passwordAcceptedByAKdcWithoutTheServersKey() throws Exception {
        final SpnegoAuthenticator authenticator = newAuthenticator(otherKrb5Conf, "keytab-server", "", "");
        try {
            final HttpServletResponse response = mock(HttpServletResponse.class);
            final SpnegoHttpServletResponse spnegoResponse = new SpnegoHttpServletResponse(response);

            final SpnegoPrincipal principal = authenticator.authenticate(basicRequest("alice", OTHER_PASSWORD), spnegoResponse);

            assertNull(principal);
            verify(response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        } finally {
            authenticator.dispose();
        }
    }

    @Test
    @DisplayName("a password the server's KDC accepts signs the user in (server password instead of a keytab)")
    void passwordAcceptedWithAServerAccountPassword() throws Exception {
        final SpnegoAuthenticator authenticator = newAuthenticator(krb5Conf, "password-server", "svcweb", SERVICE_ACCOUNT_PASSWORD);
        try {
            final HttpServletResponse response = mock(HttpServletResponse.class);

            final SpnegoPrincipal principal =
                    authenticator.authenticate(basicRequest("alice", PASSWORD), new SpnegoHttpServletResponse(response));

            assertEquals("alice@" + REALM, principal.getName());
        } finally {
            authenticator.dispose();
        }
    }

    private static SimpleKdcServer newKdc(final String name, final int port) throws Exception {
        final File workDir = Files.createDirectory(dir.resolve(name)).toFile();
        final SimpleKdcServer server = new SimpleKdcServer();
        server.setWorkDir(workDir);
        server.setKdcRealm(REALM);
        server.setKdcHost("127.0.0.1");
        server.setAllowTcp(true);
        server.setAllowUdp(false);
        server.setKdcTcpPort(port);
        server.init();
        return server;
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    private static Path writeKrb5Conf(final String name, final int port) throws IOException {
        final Path file = dir.resolve(name);
        Files.write(file, ("[libdefaults]\n default_realm = " + REALM + "\n udp_preference_limit = 1\n[realms]\n " + REALM
                + " = {\n  kdc = 127.0.0.1:" + port + "\n }\n").getBytes(StandardCharsets.UTF_8));
        return file;
    }

    private static SpnegoAuthenticator newAuthenticator(final Path krb5, final String serverModule, final String username,
            final String password) throws Exception {
        final Map<String, String> params = new HashMap<>();
        params.put("spnego.krb5.conf", krb5.toString());
        params.put("spnego.login.conf", loginConf.toString());
        params.put("spnego.login.client.module", "spnego-client");
        params.put("spnego.login.server.module", serverModule);
        params.put("spnego.preauth.username", username);
        params.put("spnego.preauth.password", password);
        params.put("spnego.allow.basic", "true");
        params.put("spnego.allow.unsecure.basic", "true");
        params.put("spnego.prompt.ntlm", "true");
        return new SpnegoAuthenticator(SpnegoFilterConfig.newInstance(new MapFilterConfig(params)));
    }

    private static HttpServletRequest basicRequest(final String username, final String password) {
        final HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader("Authorization")).thenReturn(
                "Basic " + java.util.Base64.getEncoder().encodeToString((username + ':' + password).getBytes(StandardCharsets.UTF_8)));
        return request;
    }

    private static void restore(final String key, final String value) {
        if (value == null) {
            System.clearProperty(key);
        } else {
            System.setProperty(key, value);
        }
    }

    private static final class MapFilterConfig implements FilterConfig {

        private final Map<String, String> params;

        private MapFilterConfig(final Map<String, String> params) {
            this.params = params;
        }

        @Override
        public String getFilterName() {
            return "spnego";
        }

        @Override
        public ServletContext getServletContext() {
            return null;
        }

        @Override
        public String getInitParameter(final String name) {
            return params.get(name);
        }

        @Override
        public Enumeration<String> getInitParameterNames() {
            return Collections.enumeration(params.keySet());
        }
    }
}
