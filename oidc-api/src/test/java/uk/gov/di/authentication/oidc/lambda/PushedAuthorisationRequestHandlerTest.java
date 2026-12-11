package uk.gov.di.authentication.oidc.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.OAuth2Error;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.OIDCScopeValue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import uk.gov.di.authentication.oidc.entity.ParContext;
import uk.gov.di.authentication.oidc.entity.ParResponse;
import uk.gov.di.authentication.oidc.services.PushedAuthorisationRequestService;
import uk.gov.di.orchestration.audit.TxmaAuditUser;
import uk.gov.di.orchestration.result.Err;
import uk.gov.di.orchestration.result.Result;
import uk.gov.di.orchestration.shared.entity.ClientRegistry;
import uk.gov.di.orchestration.shared.services.AuditService;
import uk.gov.di.orchestration.shared.services.ConfigurationService;
import uk.gov.di.orchestration.shared.services.Metrics;

import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_ERROR;
import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_PARSED;
import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_RECEIVED;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.CLIENT;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.CLIENT_NAME;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.ENVIRONMENT;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.ERROR_DESCRIPTION;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetrics.PUSHED_AUTHORISATION_REQUEST_ERROR;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetrics.PUSHED_AUTHORISATION_REQUEST_RECEIVED;
import static uk.gov.di.orchestration.shared.services.AuditService.MetadataPair.pair;
import static uk.gov.di.orchestration.sharedtest.helper.Constants.TEST_CALLBACK_URI;
import static uk.gov.di.orchestration.sharedtest.helper.Constants.TEST_CLIENT_ID;
import static uk.gov.di.orchestration.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasBody;
import static uk.gov.di.orchestration.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasJsonBody;
import static uk.gov.di.orchestration.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;

class PushedAuthorisationRequestHandlerTest {
    private static final String IP_ADDRESS = "123.123.123.123";
    private static final String REQUEST_URI = "urn:ietf:params:oauth:request_uri:1234";
    private static final long EXPIRY = 60L;
    private static final TxmaAuditUser AUDIT_USER = TxmaAuditUser.user().withIpAddress(IP_ADDRESS);
    private static final String ENVIRONMENT_NAME = "test";
    private static final String CLIENT_NAME_VALUE = "test-client-name";

    private final ConfigurationService configService = mock(ConfigurationService.class);
    private final PushedAuthorisationRequestService service =
            mock(PushedAuthorisationRequestService.class);
    private final AuditService auditService = mock(AuditService.class);
    private final Context context = mock(Context.class);
    private final Metrics metrics = mock(Metrics.class);

    private PushedAuthorisationRequestHandler handler;

    @BeforeEach
    void setup() {
        when(configService.getParRequestUriExpiry()).thenReturn(EXPIRY);
        when(configService.getEnvironment()).thenReturn(ENVIRONMENT_NAME);
        when(context.getAwsRequestId()).thenReturn("aws-request-id");

        // Default: every step of the pipeline succeeds and passes the context through
        when(service.parseRequestBody(any())).thenReturn(Result.ok(parContext()));
        when(service.validateParRequest(any())).thenAnswer(i -> Result.ok(i.getArgument(0)));
        when(service.validateClientAuthentication(any()))
                .thenAnswer(i -> Result.ok(i.getArgument(0)));
        when(service.parseAuthenticationRequest(any()))
                .thenAnswer(i -> Result.ok(i.getArgument(0)));
        when(service.validateAuthenticationRequest(any()))
                .thenAnswer(i -> Result.ok(i.getArgument(0)));
        when(service.validateRateLimit(any())).thenAnswer(i -> Result.ok(i.getArgument(0)));
        when(service.storeParRequest(any())).thenReturn(Result.ok(parContext()));

        handler =
                new PushedAuthorisationRequestHandler(
                        configService, service, auditService, metrics);
    }

    @Test
    void itReturns201WithTheRequestUriAndExpiryWhenTheRequestIsValid() {
        var response = handler.handleRequest(event(), context);

        assertThat(response, hasStatus(201));
        assertThat(response, hasJsonBody(new ParResponse(REQUEST_URI, EXPIRY)));
    }

    @Test
    void itSubmitsReceivedAndParsedAuditEventsWhenTheRequestIsValid() {
        handler.handleRequest(event(), context);

        verify(auditService)
                .submitAuditEventNoPrefix(
                        ORCH_PUSHED_AUTHORISATION_REQUEST_RECEIVED,
                        AuditService.UNKNOWN,
                        AUDIT_USER);
        verify(auditService)
                .submitAuditEventNoPrefix(
                        ORCH_PUSHED_AUTHORISATION_REQUEST_PARSED, TEST_CLIENT_ID, AUDIT_USER);
        verify(auditService, never())
                .submitAuditEventNoPrefix(
                        eq(ORCH_PUSHED_AUTHORISATION_REQUEST_ERROR), any(), any(), any());
    }

    @Test
    void itEmitsASuccessMetricWhenTheRequestIsValid() {
        handler.handleRequest(event(), context);

        verify(metrics)
                .increment(
                        PUSHED_AUTHORISATION_REQUEST_RECEIVED.getValue(),
                        Map.of(
                                CLIENT.getValue(), TEST_CLIENT_ID,
                                CLIENT_NAME.getValue(), CLIENT_NAME_VALUE,
                                ENVIRONMENT.getValue(), ENVIRONMENT_NAME));
        verify(metrics, never())
                .increment(eq(PUSHED_AUTHORISATION_REQUEST_ERROR.getValue()), any());
    }

    @Test
    void itReturns400AndSubmitsAnErrorAuditEventWhenTheRequestBodyCannotBeParsed() {
        var error =
                new ErrorObject(OAuth2Error.INVALID_REQUEST_CODE, "Request could not be parsed");
        when(service.parseRequestBody(any())).thenReturn(Result.err(error));

        var response = handler.handleRequest(event(), context);

        assertErrorResponse(response, error);
        assertErrorAuditEventSubmitted(error, AuditService.UNKNOWN);
        assertErrorMetricEmitted(error, "UNKNOWN");
        verify(service, never()).storeParRequest(any());
    }

    @Test
    void itReturns400AndSubmitsAnErrorAuditEventWhenThePushedAuthorisationRequestIsInvalid() {
        var error = new ErrorObject(OAuth2Error.INVALID_REQUEST_CODE, "Request missing parameters");
        when(service.validateParRequest(any())).thenReturn(Result.err(error));

        var response = handler.handleRequest(event(), context);

        assertErrorResponse(response, error);
        assertErrorAuditEventSubmitted(error, AuditService.UNKNOWN);
        assertErrorMetricEmitted(error, "UNKNOWN");
        verify(service, never()).storeParRequest(any());
    }

    @Test
    void itReturns400AndSubmitsAnErrorAuditEventWhenClientAuthenticationFails() {
        var error =
                new ErrorObject(
                        OAuth2Error.INVALID_CLIENT_CODE, "Invalid signature in private_key_jwt");
        when(service.validateClientAuthentication(any())).thenReturn(Result.err(error));

        var response = handler.handleRequest(event(), context);

        assertErrorResponse(response, error);
        assertErrorAuditEventSubmitted(error, AuditService.UNKNOWN);
        assertErrorMetricEmitted(error, "UNKNOWN");
        verify(service, never()).storeParRequest(any());
    }

    @Test
    void itReturns400AndSubmitsAnErrorAuditEventWhenTheAuthenticationRequestCannotBeParsed() {
        var error =
                errorWithClientId(
                        OAuth2Error.INVALID_REQUEST_CODE, "Failed to parse authentication request");
        when(service.parseAuthenticationRequest(any())).thenReturn(Result.err(error));

        var response = handler.handleRequest(event(), context);

        assertErrorResponse(response, error);
        assertErrorReported(error);
        verify(service, never()).storeParRequest(any());
    }

    @Test
    void itReturns400AndSubmitsAnErrorAuditEventWhenTheClientIsDeactivated() {
        var error = errorWithClientId(OAuth2Error.UNAUTHORIZED_CLIENT_CODE, "client deactivated");
        when(service.validateAuthenticationRequest(any())).thenReturn(Result.err(error));

        var response = handler.handleRequest(event(), context);

        assertErrorResponse(response, error);
        assertErrorReported(error);
        verify(service, never()).storeParRequest(any());
    }

    @Test
    void itReturns400AndSubmitsAnErrorAuditEventWhenTheClientIsRateLimited() {
        var error =
                errorWithClientId(
                        OAuth2Error.TEMPORARILY_UNAVAILABLE_CODE,
                        OAuth2Error.TEMPORARILY_UNAVAILABLE.getDescription());
        when(service.validateRateLimit(any())).thenReturn(Result.err(error));

        var response = handler.handleRequest(event(), context);

        assertErrorResponse(response, error);
        assertErrorReported(error);
        verify(service, never()).storeParRequest(any());
    }

    @Test
    void itReturns400WAndAuditsErrorAuditEventWhenStoringTheRequestFails() {
        var error =
                errorWithClientId(
                        OAuth2Error.SERVER_ERROR_CODE, OAuth2Error.SERVER_ERROR.getDescription());
        when(service.storeParRequest(any())).thenReturn(new Err<>(error));

        var response = handler.handleRequest(event(), context);

        assertThat(response, hasStatus(400));
        assertThat(response, hasBody(OAuth2Error.SERVER_ERROR.toJSONObject().toJSONString()));
        assertErrorReported(error);
    }

    private static void assertErrorResponse(
            APIGatewayProxyResponseEvent response, ErrorObject error) {
        assertThat(response, hasStatus(400));
        // client_id is used for auditing but must not be returned to the RP
        assertThat(
                response, hasBody(error.setCustomParams(Map.of()).toJSONObject().toJSONString()));
    }

    private void assertErrorAuditEventSubmitted(ErrorObject error, String expectedClientId) {
        verify(auditService)
                .submitAuditEventNoPrefix(
                        ORCH_PUSHED_AUTHORISATION_REQUEST_ERROR,
                        expectedClientId,
                        AUDIT_USER,
                        pair("description", error.getDescription()));
        verify(auditService, never())
                .submitAuditEventNoPrefix(
                        eq(ORCH_PUSHED_AUTHORISATION_REQUEST_PARSED), any(), any());
    }

    private void assertErrorReported(ErrorObject error) {
        assertErrorAuditEventSubmitted(error, TEST_CLIENT_ID);
        assertErrorMetricEmitted(error, TEST_CLIENT_ID);
    }

    private void assertErrorMetricEmitted(ErrorObject error, String expectedClientId) {
        verify(metrics)
                .increment(
                        PUSHED_AUTHORISATION_REQUEST_ERROR.getValue(),
                        Map.of(
                                CLIENT.getValue(), expectedClientId,
                                ERROR_DESCRIPTION.getValue(), error.getDescription(),
                                ENVIRONMENT.getValue(), ENVIRONMENT_NAME));
        verify(metrics, never())
                .increment(eq(PUSHED_AUTHORISATION_REQUEST_RECEIVED.getValue()), any());
    }

    private static ErrorObject errorWithClientId(String code, String description) {
        return new ErrorObject(code, description, 400, null, Map.of("client_id", TEST_CLIENT_ID));
    }

    private static ParContext parContext() {
        var clientRegistry =
                new ClientRegistry().withClientID(TEST_CLIENT_ID).withClientName(CLIENT_NAME_VALUE);
        var authRequest =
                new AuthenticationRequest.Builder(
                                ResponseType.CODE,
                                new Scope(OIDCScopeValue.OPENID),
                                new ClientID(TEST_CLIENT_ID),
                                TEST_CALLBACK_URI)
                        .build();
        return new ParContext(
                "raw-body", Map.of(), Map.of(), clientRegistry, authRequest, REQUEST_URI);
    }

    private static APIGatewayProxyRequestEvent event() {
        return new APIGatewayProxyRequestEvent()
                .withHeaders(Map.of("X-Forwarded-For", IP_ADDRESS))
                .withBody("raw-body");
    }
}
