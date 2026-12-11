package uk.gov.di.orchestration.oidc.lambda;

import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.OAuth2Error;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.auth.JWTAuthenticationClaimsSet;
import com.nimbusds.oauth2.sdk.auth.PrivateKeyJWT;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.JWTID;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.OIDCScopeValue;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import uk.gov.di.authentication.oidc.lambda.PushedAuthorisationRequestHandler;
import uk.gov.di.orchestration.shared.api.OidcAPI;
import uk.gov.di.orchestration.shared.entity.PublicKeySource;
import uk.gov.di.orchestration.shared.helpers.NowHelper;
import uk.gov.di.orchestration.shared.services.ConfigurationService;
import uk.gov.di.orchestration.sharedtest.basetest.ApiGatewayHandlerIntegrationTest;
import uk.gov.di.orchestration.sharedtest.extensions.JwksExtension;
import uk.gov.di.orchestration.sharedtest.extensions.ParRequestExtension;
import uk.gov.di.orchestration.sharedtest.extensions.RpPublicKeyCacheExtension;

import java.net.URI;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import static java.util.function.Function.identity;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_ERROR;
import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_PARSED;
import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_RECEIVED;
import static uk.gov.di.authentication.oidc.services.ParRequestStorageService.REQUEST_URI_PREFIX;
import static uk.gov.di.orchestration.sharedtest.helper.AuditAssertionsHelper.assertTxmaAuditEventsReceived;
import static uk.gov.di.orchestration.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasBody;
import static uk.gov.di.orchestration.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;
import static uk.gov.di.orchestration.sharedtest.utils.KeyPairUtils.generateRsaKeyPair;

class PushedAuthorisationRequestHandlerIntegrationTest extends ApiGatewayHandlerIntegrationTest {
    private static final String CLIENT_ID = "test-client";
    private static final URI RP_REDIRECT_URI = URI.create("https://rp-uri/redirect");
    private static final RpSigningKey STATIC_KEY = new RpSigningKey(generateRsaKeyPair(), null);
    private static final RpSigningKey JWKS_KEY =
            new RpSigningKey(generateRsaKeyPair(), "test-rp-key-id");
    private static final RpSigningKey UNREGISTERED_KEY =
            new RpSigningKey(generateRsaKeyPair(), null);

    private static final ConfigurationService configuration = TXMA_ENABLED_CONFIGURATION_SERVICE;
    private static final OidcAPI oidcApi = new OidcAPI(configuration);

    @RegisterExtension
    public static final ParRequestExtension parRequestExtension = new ParRequestExtension();

    @RegisterExtension public static final JwksExtension rpJwksExtension = new JwksExtension();

    @RegisterExtension
    public static final RpPublicKeyCacheExtension rpPublicKeyCacheExtension =
            new RpPublicKeyCacheExtension(180);

    @BeforeAll
    static void setupJwks() {
        var jwk =
                new RSAKey.Builder((RSAPublicKey) JWKS_KEY.keyPair().getPublic())
                        .keyID(JWKS_KEY.keyId())
                        .build();
        rpJwksExtension.init(new JWKSet(jwk));
    }

    @BeforeEach
    void setup() {
        clientStore
                .createClient()
                .withClientId(CLIENT_ID)
                .withRedirectUris(List.of(RP_REDIRECT_URI.toString()))
                .withPublicKeySource(PublicKeySource.STATIC)
                .withPublicKey(
                        Base64.getMimeEncoder()
                                .encodeToString(STATIC_KEY.keyPair().getPublic().getEncoded()))
                .saveToDynamo();
        handler = new PushedAuthorisationRequestHandler(configuration);
        txmaAuditQueue.clear();
    }

    @Nested
    class ValidRequest {
        @Test
        void itReturns201WithARequestUriAndExpiry() throws Exception {
            var response = pushAuthorisationRequest(validParParams());

            assertThat(response, hasStatus(201));
            var body = JSONObjectUtils.parse(response.getBody());
            assertTrue(
                    JSONObjectUtils.getString(body, "request_uri").startsWith(REQUEST_URI_PREFIX));
            assertEquals(
                    configuration.getParRequestUriExpiry(),
                    JSONObjectUtils.getLong(body, "expires_in"));
        }

        @Test
        void itStoresTheAuthenticationRequestAgainstTheReturnedRequestUri() throws Exception {
            var requestObject = requestObject(identity());
            var earliestExpiry = expiryFromNow();

            var response =
                    pushAuthorisationRequest(parParams(requestObject, CLIENT_ID, STATIC_KEY));

            var item =
                    parRequestExtension
                            .getItem(requestUriFrom(response))
                            .orElseThrow(() -> new AssertionError("No PAR request item stored"));
            assertEquals(CLIENT_ID, item.getClientId());
            assertFalse(item.isUsed());
            assertEquals(
                    List.of(requestObject.serialize()), item.getAuthRequestParams().get("request"));
            assertFalse(item.getAuthRequestParams().containsKey("client_assertion"));
            assertTrue(item.getTtl() >= earliestExpiry && item.getTtl() <= expiryFromNow());
        }

        @Test
        void itSubmitsReceivedAndParsedAuditEvents() throws Exception {
            pushAuthorisationRequest(validParParams());

            assertTxmaAuditEventsReceived(
                    txmaAuditQueue,
                    List.of(),
                    List.of(
                            ORCH_PUSHED_AUTHORISATION_REQUEST_RECEIVED,
                            ORCH_PUSHED_AUTHORISATION_REQUEST_PARSED));
        }

        @Nested
        class JwksClient {
            @BeforeEach
            void registerClientWithJwks() {
                // Replaces the static key client registered in the outer setup
                clientStore
                        .createClient()
                        .withClientId(CLIENT_ID)
                        .withRedirectUris(List.of(RP_REDIRECT_URI.toString()))
                        .withPublicKeySource(PublicKeySource.JWKS)
                        .withJwksUrl(rpJwksExtension.getJwksUrl().toString())
                        .saveToDynamo();
            }

            @Test
            void itAcceptsARequestSignedWithAKeyFromTheClientsJwks() throws Exception {
                var params = parParams(requestObject(JWKS_KEY, identity()), CLIENT_ID, JWKS_KEY);

                var response = pushAuthorisationRequest(params);

                assertThat(response, hasStatus(201));
                var item = parRequestExtension.getItem(requestUriFrom(response));
                assertTrue(item.isPresent());
                assertEquals(CLIENT_ID, item.get().getClientId());
            }
        }
    }

    @Nested
    class InvalidRequest {
        @Test
        void itRejectsARequestWithoutARequestObject() throws Exception {
            var params = validParParams();
            params.remove("request");

            var response = pushAuthorisationRequest(params);

            assertRejectedWith(
                    response,
                    new ErrorObject(
                            OAuth2Error.INVALID_REQUEST_CODE, "Request missing parameters"));
        }

        @Test
        void itRejectsARequestFromAnUnregisteredClient() throws Exception {
            var params = parParams(requestObject(identity()), "unregistered-client", STATIC_KEY);

            var response = pushAuthorisationRequest(params);

            assertRejectedWith(response, OAuth2Error.INVALID_CLIENT);
        }

        @Test
        void itRejectsAClientAssertionNotSignedByTheRegisteredKey() throws Exception {
            var params = parParams(requestObject(identity()), CLIENT_ID, UNREGISTERED_KEY);

            var response = pushAuthorisationRequest(params);

            assertRejectedWith(
                    response,
                    new ErrorObject(
                            OAuth2Error.INVALID_CLIENT_CODE,
                            "Invalid signature in private_key_jwt"));
        }

        @Test
        void itRejectsARequestObjectWithAnUnregisteredRedirectUri() throws Exception {
            var requestObject =
                    requestObject(
                            claims -> claims.claim("redirect_uri", "https://not-registered/cb"));

            var response =
                    pushAuthorisationRequest(parParams(requestObject, CLIENT_ID, STATIC_KEY));

            assertRejectedWith(response, OAuth2Error.INVALID_REQUEST);
        }

        @Test
        void itRejectsARequestObjectIntendedForTheAuthorizeEndpoint() throws Exception {
            var requestObject =
                    requestObject(claims -> claims.audience(oidcApi.authorizeURI().toString()));

            var response =
                    pushAuthorisationRequest(parParams(requestObject, CLIENT_ID, STATIC_KEY));

            assertRejectedWith(response, OAuth2Error.ACCESS_DENIED);
        }

        @Test
        void itRejectsARequestWhereClientIdInAuthRequestDoesNotMatchAssertion() throws Exception {
            var privateKeyJwt = clientAssertion(CLIENT_ID, STATIC_KEY);
            var requestObject = requestObject(identity());

            var response =
                    pushAuthorisationRequest(
                            parParamsWithPrivateKeyJwt(
                                    requestObject, "a-different-client-id", privateKeyJwt));

            assertRejectedWith(
                    response,
                    OAuth2Error.INVALID_REQUEST.setDescription("Invalid private_key_jwt"));
        }

        private void assertRejectedWith(
                APIGatewayProxyResponseEvent response, ErrorObject expectedError) {
            assertThat(response, hasStatus(400));
            assertThat(response, hasBody(expectedError.toJSONObject().toJSONString()));
            assertTrue(parRequestExtension.getAllItems().isEmpty());
            assertTxmaAuditEventsReceived(
                    txmaAuditQueue,
                    List.of(),
                    List.of(
                            ORCH_PUSHED_AUTHORISATION_REQUEST_RECEIVED,
                            ORCH_PUSHED_AUTHORISATION_REQUEST_ERROR));
        }
    }

    private APIGatewayProxyResponseEvent pushAuthorisationRequest(
            Map<String, List<String>> params) {
        return makeRequest(Optional.of(URLUtils.serializeParameters(params)), Map.of(), Map.of());
    }

    private static Map<String, List<String>> validParParams() throws JOSEException {
        return parParams(requestObject(Function.identity()), CLIENT_ID, STATIC_KEY);
    }

    private static Map<String, List<String>> parParamsWithPrivateKeyJwt(
            SignedJWT requestObject, String clientId, PrivateKeyJWT clientAssertion)
            throws JOSEException {
        var params = new HashMap<String, List<String>>();
        params.put("response_type", List.of(ResponseType.CODE.toString()));
        params.put("scope", List.of(OIDCScopeValue.OPENID.getValue()));
        params.put("client_id", List.of(clientId));
        params.put("request", List.of(requestObject.serialize()));
        params.putAll(clientAssertion.toParameters());
        return params;
    }

    private static Map<String, List<String>> parParams(
            SignedJWT requestObject, String clientId, RpSigningKey clientAssertionKey)
            throws JOSEException {
        var params = new HashMap<String, List<String>>();
        params.put("response_type", List.of(ResponseType.CODE.toString()));
        params.put("scope", List.of(OIDCScopeValue.OPENID.getValue()));
        params.put("client_id", List.of(clientId));
        params.put("request", List.of(requestObject.serialize()));
        params.putAll(clientAssertion(clientId, clientAssertionKey).toParameters());
        return params;
    }

    private static PrivateKeyJWT clientAssertion(String clientId, RpSigningKey signingKey)
            throws JOSEException {
        var claims =
                new JWTAuthenticationClaimsSet(
                        new ClientID(clientId),
                        List.of(new Audience(oidcApi.getIssuerURI())),
                        NowHelper.nowPlus(5, ChronoUnit.MINUTES),
                        null,
                        null,
                        new JWTID());
        return new PrivateKeyJWT(
                claims,
                JWSAlgorithm.RS256,
                signingKey.keyPair().getPrivate(),
                signingKey.keyId(),
                null);
    }

    private static SignedJWT requestObject(
            Function<JWTClaimsSet.Builder, JWTClaimsSet.Builder> overrides) throws JOSEException {
        return requestObject(STATIC_KEY, overrides);
    }

    private static SignedJWT requestObject(
            RpSigningKey signingKey, Function<JWTClaimsSet.Builder, JWTClaimsSet.Builder> overrides)
            throws JOSEException {
        var claims =
                new JWTClaimsSet.Builder()
                        .audience(oidcApi.parUri().toString())
                        .issuer(CLIENT_ID)
                        .claim("client_id", CLIENT_ID)
                        .claim("redirect_uri", RP_REDIRECT_URI.toString())
                        .claim("response_type", ResponseType.CODE.toString())
                        .claim("scope", OIDCScopeValue.OPENID.getValue())
                        .claim("state", new State().getValue())
                        .claim("nonce", new Nonce().getValue());

        var signedJWT =
                new SignedJWT(
                        new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(signingKey.keyId()).build(),
                        overrides.apply(claims).build());
        signedJWT.sign(new RSASSASigner(signingKey.keyPair().getPrivate()));
        return signedJWT;
    }

    private static String requestUriFrom(APIGatewayProxyResponseEvent response) throws Exception {
        return JSONObjectUtils.getString(JSONObjectUtils.parse(response.getBody()), "request_uri");
    }

    private static long expiryFromNow() {
        return Instant.now().getEpochSecond() + configuration.getParRequestUriExpiry();
    }

    // keyId is only needed for JWKS clients, where it selects the key from the key set
    private record RpSigningKey(KeyPair keyPair, String keyId) {}
}
