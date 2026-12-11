package uk.gov.di.authentication.oidc.services;

import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.OAuth2Error;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.OIDCScopeValue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import uk.gov.di.authentication.oidc.entity.AuthRequestError;
import uk.gov.di.authentication.oidc.entity.ClientRateLimitConfig;
import uk.gov.di.authentication.oidc.entity.ParContext;
import uk.gov.di.authentication.oidc.entity.RateLimitDecision;
import uk.gov.di.authentication.oidc.exceptions.InvalidAuthorizeRequestException;
import uk.gov.di.authentication.oidc.validators.RequestObjectAuthorizeValidator;
import uk.gov.di.orchestration.result.Result;
import uk.gov.di.orchestration.shared.api.OidcAPI;
import uk.gov.di.orchestration.shared.entity.ClientRegistry;
import uk.gov.di.orchestration.shared.exceptions.ClientSignatureValidationException;
import uk.gov.di.orchestration.shared.exceptions.JwksException;
import uk.gov.di.orchestration.shared.exceptions.TokenAuthInvalidException;
import uk.gov.di.orchestration.shared.services.ClientSignatureValidationService;
import uk.gov.di.orchestration.shared.services.DynamoClientService;
import uk.gov.di.orchestration.shared.validation.PrivateKeyJwtClientAuthValidator;

import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static uk.gov.di.orchestration.sharedtest.helper.Constants.CLIENT_NAME;
import static uk.gov.di.orchestration.sharedtest.helper.Constants.STATE;
import static uk.gov.di.orchestration.sharedtest.helper.Constants.TEST_BACKEND_URI;
import static uk.gov.di.orchestration.sharedtest.helper.Constants.TEST_CALLBACK_URI;
import static uk.gov.di.orchestration.sharedtest.helper.Constants.TEST_CLIENT_ID;

class PushedAuthorisationRequestServiceTest {

    private static final String JWT_BEARER =
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    private static final URI PAR_URI = URI.create(TEST_BACKEND_URI + "/par");
    private static final Map<String, String> HEADERS = Map.of("Content-Type", "x-www-form");

    private final PrivateKeyJwtClientAuthValidator privateKeyJwtClientAuthValidator =
            mock(PrivateKeyJwtClientAuthValidator.class);
    private final RequestObjectAuthorizeValidator requestObjectAuthorizeValidator =
            mock(RequestObjectAuthorizeValidator.class);
    private final OidcAPI oidcAPI = mock(OidcAPI.class);
    private final RateLimitService rateLimitService = mock(RateLimitService.class);
    private final ParRequestStorageService parRequestStorageService =
            mock(ParRequestStorageService.class);

    private PushedAuthorisationRequestService service;

    @BeforeEach
    void setup() {
        when(oidcAPI.parUri()).thenReturn(PAR_URI);
        service =
                new PushedAuthorisationRequestService(
                        mock(DynamoClientService.class),
                        mock(ClientSignatureValidationService.class),
                        privateKeyJwtClientAuthValidator,
                        oidcAPI,
                        requestObjectAuthorizeValidator,
                        rateLimitService,
                        parRequestStorageService);
    }

    @Nested
    class ParseRequestBody {
        @Test
        void itParsesAFormEncodedBodyIntoTheContext() {
            var context = contextWithRawBody("client_id=abc&request=some.jwt&scope=openid+email");

            var result = service.parseRequestBody(context);

            assertTrue(result.isOk());
            assertEquals(
                    Map.of("client_id", "abc", "request", "some.jwt", "scope", "openid email"),
                    result.getOk().body());
            assertEquals(context.rawBody(), result.getOk().rawBody());
            assertEquals(HEADERS, result.getOk().headers());
        }

        @Test
        void itReturnsAnEmptyBodyWhenTheRawBodyIsNull() {
            var result = service.parseRequestBody(contextWithRawBody(null));

            assertTrue(result.isOk());
            assertTrue(result.getOk().body().isEmpty());
        }
    }

    @Nested
    class ValidateParRequest {
        @Test
        void itReturnsOkWhenAllRequiredParametersArePresent() {
            var context = contextWithBody(validParBody());

            var result = service.validateParRequest(context);

            assertTrue(result.isOk());
            assertSame(context, result.getOk());
        }

        @ParameterizedTest
        @ValueSource(
                strings = {"client_id", "client_assertion_type", "client_assertion", "request"})
        void itReturnsInvalidRequestWhenARequiredParameterIsMissing(String missingParam) {
            var body = new HashMap<>(validParBody());
            body.remove(missingParam);

            var result = service.validateParRequest(contextWithBody(body));

            assertErr(result, OAuth2Error.INVALID_REQUEST_CODE, "Request missing parameters");
        }

        @Test
        void itReturnsInvalidRequestWhenClientAssertionTypeIsNotJwtBearer() {
            var body = new HashMap<>(validParBody());
            body.put("client_assertion_type", "urn:something:else");

            var result = service.validateParRequest(contextWithBody(body));

            assertErr(result, OAuth2Error.INVALID_REQUEST_CODE, "Request missing parameters");
        }
    }

    @Nested
    class ValidateClientAuthentication {
        @Test
        void itAddsTheClientRegistryToTheContextWhenAuthenticationIsValid() throws Exception {
            var clientRegistry = clientRegistry();
            var context = contextWithRawBody("raw-body");
            when(privateKeyJwtClientAuthValidator.validateTokenAuthAndReturnClientRegistryIfValid(
                            "raw-body", HEADERS))
                    .thenReturn(clientRegistry);

            var result = service.validateClientAuthentication(context);

            assertTrue(result.isOk());
            assertSame(clientRegistry, result.getOk().clientRegistry());
        }

        @Test
        void itReturnsTheErrorFromTheValidatorWhenAuthenticationIsInvalid() throws Exception {
            var error = OAuth2Error.INVALID_CLIENT.setDescription("Invalid signature");
            when(privateKeyJwtClientAuthValidator.validateTokenAuthAndReturnClientRegistryIfValid(
                            any(), any()))
                    .thenThrow(
                            new TokenAuthInvalidException(
                                    error,
                                    ClientAuthenticationMethod.PRIVATE_KEY_JWT,
                                    TEST_CLIENT_ID));

            var result = service.validateClientAuthentication(contextWithRawBody("raw-body"));

            assertTrue(result.isErr());
            assertSame(error, result.getErr());
        }
    }

    @Nested
    class ParseAuthenticationRequest {
        @Test
        void itParsesTheAuthenticationRequestAndStripsClientAssertionParams() {
            var body = new HashMap<>(authRequestParams());
            body.put("client_assertion", "assertion-jwt");
            body.put("client_assertion_type", JWT_BEARER);
            var context = contextWithBody(body).withClientRegistry(clientRegistry());

            var result = service.parseAuthenticationRequest(context);

            assertTrue(result.isOk());
            var authRequest = result.getOk().authenticationRequest();
            assertEquals(TEST_CLIENT_ID, authRequest.getClientID().getValue());
            assertEquals(TEST_CALLBACK_URI, authRequest.getRedirectionURI());
            assertEquals(ResponseType.CODE, authRequest.getResponseType());
            var parameters = authRequest.toParameters();
            assertFalse(parameters.containsKey("client_assertion"));
            assertFalse(parameters.containsKey("client_assertion_type"));
        }

        @Test
        void itReturnsInvalidRequestWithClientIdWhenTheRequestCannotBeParsed() {
            var body = new HashMap<>(authRequestParams());
            body.remove("response_type");
            var context = contextWithBody(body).withClientRegistry(clientRegistry());

            var result = service.parseAuthenticationRequest(context);

            assertErrWithClientId(
                    result,
                    OAuth2Error.INVALID_REQUEST_CODE,
                    "Failed to parse authentication request");
        }
    }

    @Nested
    class CheckAuthClientIdAndClientRegistry {
        @Test
        void itReturnsOkWhenClientIdsMatch() {
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));

            var result = service.checkAuthClientIdAndClientRegistry(context);

            assertTrue(result.isOk());
            assertSame(context, result.getOk());
        }

        @Test
        void itReturnsUnauthorizedClientWhenClientIdsDoNotMatch() {
            var context =
                    contextWithAuthRequest(clientRegistry(), authRequest("another-client-id"));

            var result = service.checkAuthClientIdAndClientRegistry(context);

            assertErrWithClientId(
                    result,
                    OAuth2Error.UNAUTHORIZED_CLIENT_CODE,
                    "Client ID in private_key_jwt does not match authentication request");
        }
    }

    @Nested
    class ValidateAuthenticationRequest {
        @Test
        void itReturnsOkWhenRequestIsValidAndClientIsActive() throws Exception {
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));
            when(requestObjectAuthorizeValidator.validate(context.authenticationRequest(), PAR_URI))
                    .thenReturn(Optional.empty());

            var result = service.validateAuthenticationRequest(context);

            assertTrue(result.isOk());
            assertSame(context, result.getOk());
            verify(requestObjectAuthorizeValidator)
                    .validate(context.authenticationRequest(), PAR_URI);
        }

        @Test
        void itReturnsTheValidatorErrorWhenTheRequestObjectIsInvalid() throws Exception {
            var error = OAuth2Error.INVALID_SCOPE;
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));
            when(requestObjectAuthorizeValidator.validate(any(), any()))
                    .thenReturn(Optional.of(new AuthRequestError(error, TEST_CALLBACK_URI, STATE)));

            var result = service.validateAuthenticationRequest(context);

            assertTrue(result.isErr());
            assertSame(error, result.getErr());
        }

        @Test
        void itReturnsUnauthorizedClientWhenClientIsNotActive() throws Exception {
            var context =
                    contextWithAuthRequest(
                            clientRegistry().withActive(false), authRequest(TEST_CLIENT_ID));
            when(requestObjectAuthorizeValidator.validate(any(), any()))
                    .thenReturn(Optional.empty());

            var result = service.validateAuthenticationRequest(context);

            assertErrWithClientId(
                    result, OAuth2Error.UNAUTHORIZED_CLIENT_CODE, "client deactivated");
        }

        @Test
        void itReturnsUnauthorizedClientWhenClientIsDeprecated() throws Exception {
            var context =
                    contextWithAuthRequest(
                            clientRegistry().withDeprecated(true), authRequest(TEST_CLIENT_ID));
            when(requestObjectAuthorizeValidator.validate(any(), any()))
                    .thenReturn(Optional.empty());

            var result = service.validateAuthenticationRequest(context);

            assertErrWithClientId(
                    result, OAuth2Error.UNAUTHORIZED_CLIENT_CODE, "client deprecated");
        }

        @Test
        void itReturnsInvalidRequestWithExceptionMessageWhenJwksCannotBeRetrieved()
                throws Exception {
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));
            when(requestObjectAuthorizeValidator.validate(any(), any()))
                    .thenThrow(new JwksException("Unable to retrieve JWKS"));

            var result = service.validateAuthenticationRequest(context);

            assertErrWithClientId(
                    result, OAuth2Error.INVALID_REQUEST_CODE, "Unable to retrieve JWKS");
        }

        @Test
        void itReturnsInvalidRequestWhenClientSignatureValidationFails() throws Exception {
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));
            when(requestObjectAuthorizeValidator.validate(any(), any()))
                    .thenThrow(new ClientSignatureValidationException("bad signature"));

            var result = service.validateAuthenticationRequest(context);

            assertErrWithClientId(
                    result,
                    OAuth2Error.INVALID_REQUEST_CODE,
                    OAuth2Error.INVALID_REQUEST.getDescription());
        }

        @Test
        void itReturnsInvalidRequestWhenTheAuthorizeRequestIsInvalid() throws Exception {
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));
            when(requestObjectAuthorizeValidator.validate(any(), any()))
                    .thenThrow(new InvalidAuthorizeRequestException(OAuth2Error.INVALID_REQUEST));

            var result = service.validateAuthenticationRequest(context);

            assertErrWithClientId(
                    result,
                    OAuth2Error.INVALID_REQUEST_CODE,
                    OAuth2Error.INVALID_REQUEST.getDescription());
        }
    }

    @Nested
    class ValidateRateLimit {
        @Test
        void itReturnsOkWhenTheClientIsUnderTheRateLimit() {
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));
            when(rateLimitService.getClientRateLimitDecision(
                            new ClientRateLimitConfig(TEST_CLIENT_ID, CLIENT_NAME, 10)))
                    .thenReturn(RateLimitDecision.UNDER_LIMIT_NO_ACTION);

            var result = service.validateRateLimit(context);

            assertTrue(result.isOk());
            assertSame(context, result.getOk());
        }

        @Test
        void itReturnsOkWhenTheRateLimitIsExceededButTheActionIsNone() {
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));
            when(rateLimitService.getClientRateLimitDecision(any()))
                    .thenReturn(
                            new RateLimitDecision(true, RateLimitDecision.RateLimitAction.NONE));

            var result = service.validateRateLimit(context);

            assertTrue(result.isOk());
        }

        @Test
        void itReturnsTemporarilyUnavailableWhenTheRateLimitIsExceededWithReturnToRp() {
            var context = contextWithAuthRequest(clientRegistry(), authRequest(TEST_CLIENT_ID));
            when(rateLimitService.getClientRateLimitDecision(any()))
                    .thenReturn(RateLimitDecision.OVER_LIMIT_RETURN_TO_RP);

            var result = service.validateRateLimit(context);

            assertErrWithClientId(
                    result,
                    OAuth2Error.TEMPORARILY_UNAVAILABLE_CODE,
                    OAuth2Error.TEMPORARILY_UNAVAILABLE.getDescription());
        }
    }

    @Nested
    class StoreParRequest {
        @Test
        void itDelegatesToTheStorageServiceAndAddsTheRequestUriToTheContext() {
            var requestUri = ParRequestStorageService.REQUEST_URI_PREFIX + "1234";
            var context = fullContext(clientRegistry(), authRequest(TEST_CLIENT_ID), requestUri);
            when(parRequestStorageService.storeParRequest(context))
                    .thenReturn(Result.ok(requestUri));

            var result = service.storeParRequest(context);

            assertTrue(result.isOk());
            assertEquals(context, result.getOk());
            verify(parRequestStorageService).storeParRequest(context);
        }
    }

    private static void assertErr(
            Result<?, ErrorObject> result, String expectedCode, String expectedDescription) {
        assertTrue(result.isErr());
        assertEquals(expectedCode, result.getErr().getCode());
        assertEquals(expectedDescription, result.getErr().getDescription());
    }

    private static void assertErrWithClientId(
            Result<?, ErrorObject> result, String expectedCode, String expectedDescription) {
        assertErr(result, expectedCode, expectedDescription);
        assertEquals(400, result.getErr().getHTTPStatusCode());
        assertEquals(Map.of("client_id", TEST_CLIENT_ID), result.getErr().getCustomParams());
    }

    private static Map<String, String> validParBody() {
        return Map.of(
                "client_id",
                TEST_CLIENT_ID,
                "client_assertion_type",
                JWT_BEARER,
                "client_assertion",
                "assertion-jwt",
                "request",
                "request-jwt");
    }

    private static Map<String, String> authRequestParams() {
        return Map.of(
                "client_id", TEST_CLIENT_ID,
                "response_type", "code",
                "scope", "openid",
                "redirect_uri", TEST_CALLBACK_URI.toString(),
                "state", "some-state",
                "nonce", "some-nonce");
    }

    private static ClientRegistry clientRegistry() {
        return new ClientRegistry()
                .withClientID(TEST_CLIENT_ID)
                .withClientName(CLIENT_NAME)
                .withRedirectUrls(List.of(TEST_CALLBACK_URI.toString()))
                .withRateLimit(10);
    }

    private static AuthenticationRequest authRequest(String clientId) {
        return new AuthenticationRequest.Builder(
                        ResponseType.CODE,
                        new Scope(OIDCScopeValue.OPENID),
                        new ClientID(clientId),
                        TEST_CALLBACK_URI)
                .state(STATE)
                .nonce(new Nonce())
                .build();
    }

    private static ParContext contextWithRawBody(String rawBody) {
        return new ParContext(rawBody, HEADERS, null, null, null, null);
    }

    private static ParContext contextWithBody(Map<String, String> body) {
        return new ParContext("raw-body", HEADERS, body, null, null, null);
    }

    private static ParContext contextWithAuthRequest(
            ClientRegistry clientRegistry, AuthenticationRequest authRequest) {
        return new ParContext("raw-body", HEADERS, Map.of(), clientRegistry, authRequest, null);
    }

    private static ParContext fullContext(
            ClientRegistry clientRegistry, AuthenticationRequest authRequest, String requestUri) {
        return new ParContext(
                "raw-body", HEADERS, Map.of(), clientRegistry, authRequest, requestUri);
    }
}
