/** 
 * Copyright (C) 2009 "Darwin V. Felix" <darwinfelix@users.sourceforge.net>
 * 
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 * 
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 * 
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307 USA
 */

package org.codelibs.spnego;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.PrivilegedActionException;
import java.security.PrivilegedExceptionAction;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.kerberos.KerberosPrincipal;
import javax.security.auth.login.AppConfigurationEntry;
import javax.security.auth.login.Configuration;
import javax.security.auth.login.LoginContext;
import javax.security.auth.login.LoginException;

import org.codelibs.spnego.SpnegoHttpFilter.Constants;
import org.ietf.jgss.GSSContext;
import org.ietf.jgss.GSSCredential;
import org.ietf.jgss.GSSException;
import org.ietf.jgss.GSSManager;
import org.ietf.jgss.GSSName;

import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Handles <a href="http://en.wikipedia.org/wiki/SPNEGO">SPNEGO</a> or <a
 * href="http://en.wikipedia.org/wiki/Basic_access_authentication">Basic</a>
 * authentication.
 * 
 * <p>
 * <b>Be cautious about who you give a reference to.</b>
 * </p>
 * 
 * <p>
 * Basic Authentication must be enabled through the filter configuration. See
 * an example web.xml configuration in the <a href="http://spnego.sourceforge.net/spnego_tomcat.html" 
 * target="_blank">installing on tomcat</a> documentation or the 
 * {@link SpnegoHttpFilter} javadoc. 
 * </p>
 * 
 * <p>
 * Localhost is supported but must be enabled through the filter configuration. Allowing 
 * requests to come from the DNS http://localhost will obviate the requirement that a 
 * service must have an SPN. <b>Note that Kerberos authentication (if localhost) does 
 * not occur but instead simply returns the <code>System.getProperty("user.name")</code> 
 * or the Server's pre-authentication username.</b>
 * </p>
 * 
 * <p>
 * NTLM tokens are NOT supported. However it is still possible to avoid an error 
 * being returned by downgrading the authentication from Negotiate NTLM to Basic Auth.
 * </p>
 * 
 * <p>
 * See the <a href="http://spnego.sourceforge.net/reference_docs.html" 
 * target="_blank">reference docs</a> on how to configure the web.xml to prompt 
 * when if a request is being made using NTLM.
 * </p>
 * 
 * <p>
 * Finally, to see a working example and instructions on how to use a keytab, take 
 * a look at the <a href="http://spnego.sourceforge.net/server_keytab.html"
 * target="_blank">creating a server keytab</a> example.
 * </p>
 * 
 * @author Darwin V. Felix
 * 
 */
public final class SpnegoAuthenticator {

    private static final Logger LOGGER = Logger.getLogger(Constants.LOGGER_NAME);
    
    /** Upper bound on the length of a failure text that comes from a KDC, as written to the log. */
    private static final int MAX_LOGGED_REASON_LENGTH = 200;

    /** GSSContext is not thread-safe. */
    private static final Lock LOCK = new ReentrantLock();
    
    /** Default GSSManager. */
    private static final GSSManager MANAGER = GSSManager.getInstance();
    
    /** Flag to indicate if BASIC Auth is allowed. */
    private final boolean allowBasic;
    
    /** Flag to indicate if credential delegation is allowed. */
    private final boolean allowDelegation;

    /** Flag to skip auth if localhost. */
    private final boolean allowLocalhost;

    /** Flag to indicate if non-SSL BASIC Auth allowed. */
    private final boolean allowUnsecure;
    
    /** Flag to indicate if NTLM is accepted. */
    private final boolean promptIfNtlm;

    /** Login Context module name for client auth. */
    private final String clientModuleName;

    /** Login Context server uses for pre-authentication. */
    private final LoginContext loginContext;

    /** Credentials server uses for authenticating requests. */
    private final GSSCredential serverCredentials;
    
    /** Server Principal used for pre-authentication. */
    private final KerberosPrincipal serverPrincipal;

    /**
     * Create an authenticator for SPNEGO and/or BASIC authentication.
     * 
     * @param config servlet filter initialization parameters
     * @throws LoginException if the server fails to login
     * @throws GSSException if a GSS-API error occurs
     * @throws PrivilegedActionException if a privileged action fails
     */
    public SpnegoAuthenticator(final SpnegoFilterConfig config)
        throws LoginException, GSSException, PrivilegedActionException {

        LOGGER.fine(() -> "config=" + config);

        this.allowBasic = config.isBasicAllowed();
        this.allowUnsecure = config.isUnsecureAllowed();  
        this.clientModuleName = config.getClientLoginModule();
        this.allowLocalhost = config.isLocalhostAllowed();
        this.promptIfNtlm = config.downgradeNtlm();
        this.allowDelegation = config.isDelegationAllowed();

        if (config.useKeyTab()) {
            this.loginContext = newServerLoginContext(config.getServerLoginModule()
                    , null, config.refreshKrb5Config());
        } else {
            final CallbackHandler handler = SpnegoProvider.getUsernamePasswordHandler(
                    config.getPreauthUsername()
                    , config.getPreauthPassword());

            this.loginContext = newServerLoginContext(config.getServerLoginModule()
                    , handler, config.refreshKrb5Config());
        }

        LOGGER.fine(() -> "logging in context: " + loginContext);
        this.loginContext.login();

        // login() succeeded, so the Subject now holds the server's Kerberos keys.
        // Anything that fails below aborts construction, which means dispose() can
        // never be called and the Subject would stay logged in for good. The trailing
        // log call is inside the guard too: Logger propagates whatever the message
        // supplier throws, so it belongs on the same side of the try as the rest.
        try {
            this.serverCredentials = SpnegoProvider.getServerCredential(
                    this.loginContext.getSubject());

            final GSSName serverName = this.serverCredentials.getName();
            if (null == serverName) {
                // GSSException only renders the detail message when the minor code is non-zero.
                throw new GSSException(GSSException.DEFECTIVE_CREDENTIAL, 1
                        , "the server login module produced an unbound acceptor credential with no name;"
                        + " a named server principal is required, so do not configure principal = *");
            }
            this.serverPrincipal = new KerberosPrincipal(serverName.toString());

            LOGGER.fine(() -> "serverCredentials: " + serverCredentials + ", serverPrincipal: " + serverPrincipal);
        } catch (final Throwable t) {
            logoutAfterFailedConstruction(t);
            throw t;
        }
    }
    
    /**
     * Create an authenticator for SPNEGO and/or BASIC authentication. For third-party 
     * code/frameworks that want to authenticate via their own filter/valve/code/etc.
     * 
     * <p>
     * The ExampleSpnegoAuthenticatorValve.java demonstrates a working example of 
     * how to use this constructor.
     * </p>
     * 
     * <p>
     * Example of some Map keys and values: <br>
     * <code>
     * 
     * Map map = new HashMap();
     * map.put("spnego.krb5.conf", "krb5.conf");
     * map.put("spnego.allow.basic", "true");
     * map.put("spnego.preauth.username", "dfelix");
     * map.put("spnego.preauth.password", "myp@s5");
     * ...
     * 
     * SpnegoAuthenticator authenticator = new SpnegoAuthenticator(map);
     * ...
     * </code>
     * </p>
     * 
     * @param config map of configuration parameters
     * @throws LoginException if the server fails to login
     * @throws GSSException if a GSS-API error occurs
     * @throws PrivilegedActionException if a privileged action fails
     * @throws FileNotFoundException if a referenced file cannot be found
     * @throws URISyntaxException if a configured URI is malformed
     */
    public SpnegoAuthenticator(final Map<String, String> config) 
        throws LoginException, GSSException, PrivilegedActionException
        , FileNotFoundException, URISyntaxException {

        this(SpnegoFilterConfig.getInstance(new FilterConfig() {

            private final Map<String, String> map = Collections.unmodifiableMap(config);
            
            @Override
            public String getFilterName() {
                throw new UnsupportedOperationException();
            }

            @Override
            public String getInitParameter(final String param) {
                if (null == map.get(param)) {
                    throw new NullPointerException("Config missing param value for: " + param);
                }
                return map.get(param);
            }

            @Override
            public Enumeration<String> getInitParameterNames() {
                throw new UnsupportedOperationException();
            }

            @Override
            public ServletContext getServletContext() {
                throw new UnsupportedOperationException();
            }
        }));
    }
    
    /**
     * Create an authenticator for SPNEGO and/or BASIC authentication.
     * 
     * @param loginModuleName module named defined in login.conf
     * @param config servlet filter initialization parameters
     * @throws LoginException if the server fails to login
     * @throws GSSException if a GSS-API error occurs
     * @throws PrivilegedActionException if a privileged action fails
     */
    public SpnegoAuthenticator(final String loginModuleName
        , final SpnegoFilterConfig config) throws LoginException
        , GSSException, PrivilegedActionException {

        LOGGER.fine(() -> "loginModuleName=" + loginModuleName);

        this.allowBasic = config.isBasicAllowed();
        this.allowUnsecure = config.isUnsecureAllowed();  
        this.clientModuleName = config.getClientLoginModule();
        this.allowLocalhost = config.isLocalhostAllowed();
        this.promptIfNtlm = config.downgradeNtlm();
        this.allowDelegation = config.isDelegationAllowed();

        final String username = config.getPreauthUsername();
        final boolean hasUsername = null != username && !username.trim().isEmpty();
        
        if (hasUsername) {
            this.loginContext = newServerLoginContext(loginModuleName
                , SpnegoProvider.getUsernamePasswordHandler(username
                    , config.getPreauthPassword()), config.refreshKrb5Config());
        } else if (config.useKeyTab()) {
            this.loginContext = newServerLoginContext(loginModuleName
                , null, config.refreshKrb5Config());
        } else {
            throw new IllegalArgumentException(
                "Must provide a username/password or specify a keytab file");
        }

        this.loginContext.login();

        // See the filter config constructor: a failure after a successful login()
        // has to release the server credential and log the Subject out here, as
        // dispose() will never run.
        try {
            this.serverCredentials = SpnegoProvider.getServerCredential(
                    this.loginContext.getSubject());

            final GSSName serverName = this.serverCredentials.getName();
            if (null == serverName) {
                // GSSException only renders the detail message when the minor code is non-zero.
                throw new GSSException(GSSException.DEFECTIVE_CREDENTIAL, 1
                        , "the server login module produced an unbound acceptor credential with no name;"
                        + " a named server principal is required, so do not configure principal = *");
            }
            this.serverPrincipal = new KerberosPrincipal(serverName.toString());
        } catch (final Throwable t) {
            logoutAfterFailedConstruction(t);
            throw t;
        }
    }

    /**
     * Creates the LoginContext the server pre-authenticates with.
     * 
     * <p>
     * With <code>refreshKrb5Config</code> the login module entries of the server 
     * module get the Krb5LoginModule option of the same name, which makes the login 
     * reload the JVM-wide Kerberos configuration from <code>java.security.krb5.conf</code> 
     * before it runs. The JDK offers no other supported way to reload it, and the 
     * login.conf a deployer wrote is left as it is.
     * </p>
     * 
     * @param moduleName name of the server module in login.conf
     * @param handler callback handler, or null to use the default one
     * @param refreshKrb5Config true to reload the Kerberos configuration
     * @return a LoginContext that has not logged in yet
     * @throws LoginException if the LoginContext cannot be created
     */
    private static LoginContext newServerLoginContext(final String moduleName
        , final CallbackHandler handler, final boolean refreshKrb5Config) 
        throws LoginException {

        if (!refreshKrb5Config) {
            return null == handler 
                    ? new LoginContext(moduleName) : new LoginContext(moduleName, handler);
        }

        final Configuration base = Configuration.getConfiguration();
        final Configuration refreshing = new Configuration() {
            @Override
            public AppConfigurationEntry[] getAppConfigurationEntry(final String name) {
                final AppConfigurationEntry[] entries = base.getAppConfigurationEntry(name);
                if (null == entries || !moduleName.equals(name)) {
                    return entries;
                }
                final AppConfigurationEntry[] result = new AppConfigurationEntry[entries.length];
                for (int i = 0; i < entries.length; i++) {
                    final Map<String, Object> options = new HashMap<>(entries[i].getOptions());
                    options.put("refreshKrb5Config", "true");
                    result[i] = new AppConfigurationEntry(entries[i].getLoginModuleName()
                            , entries[i].getControlFlag(), options);
                }
                return result;
            }

            @Override
            public void refresh() {
                base.refresh();
            }
        };

        // a null handler makes LoginContext load the default one, as above
        return new LoginContext(moduleName, null, handler, refreshing);
    }

    /**
     * Releases the server credential and logs the server's LoginContext out after
     * construction failed.
     *
     * <p>
     * Only call this once login() has succeeded but the constructor is about to
     * throw. The half-built object is never handed to the caller, so dispose() -
     * the usual place to release both - can no longer be reached. The same two
     * resources are released here, in the order dispose() uses them. That is
     * lifecycle symmetry and prompt release rather than a leak fix: the abandoned
     * objects are unreachable and are collected like any others.
     * </p>
     *
     * <p>
     * A Throwable is accepted rather than an Exception so that an Error raised
     * while the JGSS provider is being loaded - a NoClassDefFoundError, say - runs
     * the cleanup too instead of escaping past it.
     * </p>
     *
     * @param cause the failure that aborted construction
     */
    private void logoutAfterFailedConstruction(final Throwable cause) {
        LOGGER.fine(() -> "logging out context after failed construction: " + loginContext);
        // Still null when getServerCredential() itself is what failed.
        if (null != this.serverCredentials) {
            try {
                this.serverCredentials.dispose();
            } catch (GSSException e) {
                // Never let the cleanup hide why construction actually failed.
                cause.addSuppressed(e);
                LOGGER.log(Level.WARNING, e, () -> "Dispose failed.");
            }
        }
        try {
            this.loginContext.logout();
        } catch (LoginException lex) {
            // Never let the cleanup hide why construction actually failed.
            cause.addSuppressed(lex);
            LOGGER.log(Level.WARNING, lex, () -> "Logout failed.");
        }
    }

    /**
     * Returns the KerberosPrincipal of the user/client making the HTTP request.
     * 
     * <p>
     * Null may be returned if client did not provide auth info.
     * </p>
     * 
     * <p>
     * Method will throw UnsupportedOperationException if client authz 
     * request is NOT "Negotiate" or "Basic". 
     * </p>
     * @param req servlet request
     * @param resp servlet response
     * 
     * @return null if auth not complete else SpnegoPrincipal of client
     * @throws GSSException if a GSS-API error occurs
     * @throws IOException if an I/O error occurs
     */
    public SpnegoPrincipal authenticate(final HttpServletRequest req
        , final SpnegoHttpServletResponse resp) throws GSSException
        , IOException {
                
        // Skip auth if localhost
        if (this.allowLocalhost && this.isLocalhost(req)) {
            return doLocalhost();
        }

        // domain/realm of server
        final String serverRealm = this.serverPrincipal.getRealm();
        
        // determine if we allow basic
        final boolean basicSupported = 
            this.allowBasic && (this.allowUnsecure || req.isSecure());
        
        LOGGER.fine(() -> "Negotiating: serverRealm: " + serverRealm + ", basicSupported: " + basicSupported + ", promptIfNtlm: "
                + promptIfNtlm);
        final SpnegoPrincipal principal;
        final SpnegoAuthScheme scheme = SpnegoProvider.negotiate(
                req, resp, basicSupported, this.promptIfNtlm, serverRealm);
        
        // NOTE: this may also occur if we do not allow Basic Auth and
        // the client only supports Basic Auth
        if (null == scheme) {
            LOGGER.fine(() -> "scheme null.");
            return null;
        }

        // NEGOTIATE scheme
        if (scheme.isNegotiateScheme()) {
            principal = doSpnegoAuth(scheme, resp);
            
        // BASIC scheme
        } else if (scheme.isBasicScheme()) {
            // check if we allow Basic Auth AND if can be un-secure
            if (basicSupported) {
                principal = doBasicAuth(scheme, resp);
            } else {
                LOGGER.severe(() -> "allowBasic=" + this.allowBasic 
                        + "; allowUnsecure=" + this.allowUnsecure
                        + "; req.isSecure()=" + req.isSecure());
                throw new UnsupportedOperationException("Basic Auth not allowed"
                        + " or SSL required.");
            }

        // Unsupported scheme
        } else {
            throw new UnsupportedOperationException("scheme=" + scheme);
        }

        return principal;
    }
    
    /**
     * Logout. Since server uses LoginContext to login/pre-authenticate, we must
     * also logout when we are done using this object.
     * 
     * <p>
     * Generally, instantiators of this class should be the only to call 
     * dispose() as it indicates that this class will no longer be used.
     * </p>
     */
    public void dispose() {
        if (null != this.serverCredentials) {
            try {
                this.serverCredentials.dispose();
            } catch (GSSException e) {
                LOGGER.log(Level.WARNING, e, () -> "Dispose failed.");
            }
        }
        if (null != this.loginContext) {
            try {
                this.loginContext.logout();
            } catch (LoginException lex) {
                LOGGER.log(Level.WARNING, lex, () -> "Logout failed.");
            }
        }
    }
    
    /**
     * Performs authentication using the BASIC Auth mechanism.
     *
     * <p>
     * Returns null if authentication failed or if the provided 
     * the auth scheme did not contain BASIC Auth data/token.
     * </p>
     * 
     * @return SpnegoPrincipal for the given auth scheme.
     */
    private SpnegoPrincipal doBasicAuth(final SpnegoAuthScheme scheme
        , final SpnegoHttpServletResponse resp) throws IOException {
        LOGGER.fine(() -> "Starting Basic Auth...");

        final byte[] data = scheme.getToken();

        if (0 == data.length) {
            LOGGER.fine(() -> "Basic Auth data was NULL.");
            return null;
        }

        final String tokenData = new String(data, StandardCharsets.UTF_8);
        final String[] basicData = tokenData.split(":", 2);

        // assert
        if (basicData.length != 2) {
            throw new IllegalArgumentException("Username/Password may"
                    + " have contained an invalid character. basicData.length=" 
                    + basicData.length);
        }

        // substring to remove domain (if provided)
        final String username = basicData[0].substring(basicData[0].indexOf('\\') + 1);
        final String password = basicData[1];
        final CallbackHandler handler = SpnegoProvider.getUsernamePasswordHandler(
                username, password);
        
        SpnegoPrincipal principal = null;
        
        try {
            // assert
            if (null == username || username.isEmpty()) {
                throw new LoginException("Username is required.");
            }

            final LoginContext cntxt = new LoginContext(this.clientModuleName, handler);

            LOGGER.fine(() -> "logging in context: " + cntxt);
            // validate username/password by login/logout  
            cntxt.login();
            try {
                verifyKdc(cntxt.getSubject());
            } finally {
                cntxt.logout();
            }

            principal = new SpnegoPrincipal(username + '@' 
                    + this.serverPrincipal.getRealm()
                    , KerberosPrincipal.KRB_NT_PRINCIPAL);
            LOGGER.fine(() -> "principal: " + username + '@' + this.serverPrincipal.getRealm());

        } catch (LoginException lex) {
            LOGGER.log(Level.FINE, lex, () -> "Login failed. username=" + username);

            resp.setHeader(Constants.AUTHN_HEADER, Constants.NEGOTIATE_HEADER);
            resp.addHeader(Constants.AUTHN_HEADER, Constants.BASIC_HEADER 
                    + " realm=\"" + this.serverPrincipal.getRealm() + '\"');

            resp.setStatus(HttpServletResponse.SC_UNAUTHORIZED, true);
        }

        return principal;
    }

    /**
     * Checks that the KDC which accepted a Basic Auth password also holds the key of this server.
     *
     * <p>
     * A successful password login only shows that whoever answered the request knew a key 
     * derived from the password, which an impostor KDC can choose. So the user's new ticket 
     * is exchanged for a service ticket to this server, and that ticket is accepted with the 
     * server's own credential, as the token of a Negotiate request would be. Only a KDC that 
     * holds the server's key can issue such a ticket.
     * </p>
     * 
     * @param subject the subject of the user who has just logged in
     * @throws LoginException if no ticket this server can accept was obtained
     */
    private void verifyKdc(final Subject subject) throws LoginException {
        GSSContext context = null;
        try {
            final byte[] token = Subject.doAs(subject, (PrivilegedExceptionAction<byte[]>) this::newServiceToken);

            SpnegoAuthenticator.LOCK.lock();
            try {
                context = SpnegoAuthenticator.MANAGER.createContext(this.serverCredentials);
                context.acceptSecContext(token, 0, token.length);
                if (!context.isEstablished()) {
                    throw new GSSException(GSSException.FAILURE);
                }
            } finally {
                SpnegoAuthenticator.LOCK.unlock();
            }
        } catch (final GSSException | PrivilegedActionException e) {
            final Throwable cause = e instanceof PrivilegedActionException ? e.getCause() : e;
            // the text may come from the KDC, which is the party in doubt here
            final String text = String.valueOf(cause.getMessage()).replaceAll("[\\p{Cc}\\p{Cf}\\u2028\\u2029]", "?");
            final String reason = text.length() > MAX_LOGGED_REASON_LENGTH ? text.substring(0, MAX_LOGGED_REASON_LENGTH) : text;
            LOGGER.warning(() -> "Basic Auth refused: the password was accepted, but no service ticket for "
                    + this.serverPrincipal.getName() + " that this server can verify was obtained: " + reason);
            final LoginException failure = new LoginException("The KDC could not be verified.");
            failure.initCause(cause);
            throw failure;
        } finally {
            if (null != context) {
                SpnegoAuthenticator.LOCK.lock();
                try {
                    context.dispose();
                } catch (final GSSException e) {
                    LOGGER.log(Level.WARNING, e, () -> "Dispose failed.");
                } finally {
                    SpnegoAuthenticator.LOCK.unlock();
                }
            }
        }
    }

    /**
     * Obtains a service ticket to this server for the current subject.
     * 
     * @return the token a client would send to this server
     * @throws GSSException if no ticket can be obtained
     */
    private byte[] newServiceToken() throws GSSException {
        final GSSContext context = SpnegoAuthenticator.MANAGER.createContext(this.serverCredentials.getName()
                , SpnegoProvider.SPNEGO_OID
                , SpnegoAuthenticator.MANAGER.createCredential(
                        null, GSSCredential.DEFAULT_LIFETIME, SpnegoProvider.SPNEGO_OID, GSSCredential.INITIATE_ONLY)
                , GSSContext.DEFAULT_LIFETIME);
        try {
            context.requestMutualAuth(false);
            return context.initSecContext(new byte[0], 0, 0);
        } finally {
            context.dispose();
        }
    }

    private SpnegoPrincipal doLocalhost() {
        final String username = System.getProperty("user.name");
        
        if (null == username || username.isEmpty()) {
            LOGGER.fine(() -> "login as server.principal:" + serverPrincipal.getName() + " on localhost");
            return new SpnegoPrincipal(this.serverPrincipal.getName() + '@' 
                    + this.serverPrincipal.getRealm()
                    , this.serverPrincipal.getNameType());            
        } else {
            LOGGER.fine(() -> "login as user.name:" + username + " on localhost");
            return new SpnegoPrincipal(username + '@' 
                    + this.serverPrincipal.getRealm()
                    , KerberosPrincipal.KRB_NT_PRINCIPAL);            
        }
    }

    /**
     * Performs authentication using the SPNEGO mechanism.
     *
     * <p>
     * Returns null if authentication failed or if the provided 
     * the auth scheme did not contain the SPNEGO/GSS token.
     * </p>
     * 
     * @return SpnegoPrincipal for the given auth scheme.
     */
    private SpnegoPrincipal doSpnegoAuth(
        final SpnegoAuthScheme scheme, final SpnegoHttpServletResponse resp) 
        throws GSSException, IOException {
        LOGGER.fine(() -> "Starting SPNEGO Auth: " + scheme);

        final String principal;
        final byte[] gss = scheme.getToken();

        if (0 == gss.length) {
            LOGGER.fine(() -> "GSS data was NULL.");
            return null;
        }

        GSSContext context = null;
        GSSCredential delegCred = null;
        LOGGER.fine(() -> "serverCredentials: " + serverCredentials);
        
        try {
            final byte[] token;
            
            SpnegoAuthenticator.LOCK.lock();
            try {
                context = SpnegoAuthenticator.MANAGER.createContext(this.serverCredentials);
                if (LOGGER.isLoggable(Level.FINE)) {
                    LOGGER.fine("context: " + context);
                }
                token = context.acceptSecContext(gss, 0, gss.length);
            } finally {
                SpnegoAuthenticator.LOCK.unlock();
            }

            if (LOGGER.isLoggable(Level.FINE)) {
                LOGGER.fine("Mechanism: " + context.getMech());
            }

            if (null == token) {
                LOGGER.fine(() -> "Token was NULL.");
                return null;
            }

            resp.setHeader(Constants.AUTHN_HEADER, Constants.NEGOTIATE_HEADER 
                    + ' ' + Base64.encode(token));

            final boolean established = context.isEstablished();
            final boolean protReady = context.isProtReady();
            LOGGER.fine(() -> "established: " + established + ", protReady: " + protReady);
            if (!established && !protReady) {
                LOGGER.fine(() -> "context is not established. ");
                resp.setStatus(HttpServletResponse.SC_UNAUTHORIZED, true);
                return null;
            }

            principal = context.getSrcName().toString();
            LOGGER.fine(() -> "principal from GSS: " + principal);
            
            if (this.allowDelegation && context.getCredDelegState()) {
                final GSSCredential gssCredential = context.getDelegCred();
                delegCred = gssCredential;
                LOGGER.fine(() -> "GSSCredential found: " + gssCredential);
            }

        } finally {
            if (null != context) {
                SpnegoAuthenticator.LOCK.lock();
                try {
                    LOGGER.fine(() -> "Disposing GSSContext...");
                    context.dispose();
                } finally {
                    SpnegoAuthenticator.LOCK.unlock();
                }
            }
        }

        return new SpnegoPrincipal(principal, KerberosPrincipal.KRB_NT_PRINCIPAL, delegCred);
    }
    
    /**
     * Returns the realm of the server principal used for pre-authentication.
     *
     * @return the server's Kerberos realm
     */
    public String getServerRealm() {
        return this.serverPrincipal.getRealm();
    }

    /**
     * Returns true if HTTP request is from the same host (localhost).
     * 
     * @param req servlet request
     * @return true if HTTP request is from the same host (localhost)
     */
    private boolean isLocalhost(final HttpServletRequest req) {
        boolean isLocal = req.getLocalAddr().equals(req.getRemoteAddr());
        
        if (!isLocal && "0.0.0.0".equals(req.getLocalAddr()) // NOPMD
                && "0:0:0:0:0:0:0:1".equals(req.getRemoteAddr())) { // NOPMD
            isLocal = true;
        }
        
        return isLocal;
    }
}
