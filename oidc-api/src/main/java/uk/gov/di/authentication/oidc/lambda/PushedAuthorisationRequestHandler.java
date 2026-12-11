package uk.gov.di.authentication.oidc.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import com.nimbusds.oauth2.sdk.ErrorObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.ThreadContext;
import software.amazon.awssdk.core.warmup.SdkWarmUp;
import uk.gov.di.authentication.oidc.entity.ParContext;
import uk.gov.di.authentication.oidc.entity.ParResponse;
import uk.gov.di.authentication.oidc.services.PushedAuthorisationRequestService;
import uk.gov.di.orchestration.audit.TxmaAuditUser;
import uk.gov.di.orchestration.result.Result;
import uk.gov.di.orchestration.shared.helpers.ApiResponse;
import uk.gov.di.orchestration.shared.helpers.IpAddressHelper;
import uk.gov.di.orchestration.shared.services.AuditService;
import uk.gov.di.orchestration.shared.services.ConfigurationService;
import uk.gov.di.orchestration.shared.services.Metrics;

import java.util.Map;

import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_ERROR;
import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_PARSED;
import static uk.gov.di.authentication.oidc.domain.OidcAuditableEvent.ORCH_PUSHED_AUTHORISATION_REQUEST_RECEIVED;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.CLIENT;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.CLIENT_NAME;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.ENVIRONMENT;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.ERROR_DESCRIPTION;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetrics.PUSHED_AUTHORISATION_REQUEST_ERROR;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetrics.PUSHED_AUTHORISATION_REQUEST_RECEIVED;
import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.LogFieldName.AWS_REQUEST_ID;
import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.LogFieldName.CLIENT_ID;
import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.attachIpAddressAndUserAgentToLogs;
import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.attachLogFieldToLogs;
import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.attachTraceId;

public class PushedAuthorisationRequestHandler
        implements RequestHandler<APIGatewayProxyRequestEvent, APIGatewayProxyResponseEvent> {
    private static final Logger LOG = LogManager.getLogger(PushedAuthorisationRequestHandler.class);
    private final PushedAuthorisationRequestService pushedAuthorisationRequestService;
    private final ConfigurationService configurationService;
    private final AuditService auditService;
    private final Metrics metrics;

    public PushedAuthorisationRequestHandler() {
        this(ConfigurationService.getInstance());
    }

    public PushedAuthorisationRequestHandler(ConfigurationService configurationService) {
        this.configurationService = configurationService;
        this.metrics = new Metrics(configurationService);
        this.pushedAuthorisationRequestService =
                new PushedAuthorisationRequestService(configurationService, metrics);
        this.auditService = new AuditService(configurationService);
        if (configurationService.useSnapstartSdkPriming()) {
            SdkWarmUp.warmUp();
        }
    }

    public PushedAuthorisationRequestHandler(
            ConfigurationService configurationService,
            PushedAuthorisationRequestService pushedAuthorisationRequestService,
            AuditService auditService,
            Metrics metrics) {
        this.configurationService = configurationService;
        this.pushedAuthorisationRequestService = pushedAuthorisationRequestService;
        this.auditService = auditService;
        this.metrics = metrics;
    }

    @Override
    public APIGatewayProxyResponseEvent handleRequest(
            APIGatewayProxyRequestEvent input, Context context) {
        attachTracingInformation(input, context);
        LOG.info("Par request received");
        var ipAddress = IpAddressHelper.extractIpAddress(input);
        var user = TxmaAuditUser.user().withIpAddress(ipAddress);

        submitRequestReceivedEvent(user);

        return pushedAuthorisationRequestService
                .parseRequestBody(ParContext.from(input))
                .flatMap(pushedAuthorisationRequestService::validateParRequest)
                .flatMap(pushedAuthorisationRequestService::validateClientAuthentication)
                .tap(c -> attachLogFieldToLogs(CLIENT_ID, c.clientRegistry().getClientID()))
                .flatMap(pushedAuthorisationRequestService::parseAuthenticationRequest)
                .flatMap(pushedAuthorisationRequestService::validateAuthenticationRequest)
                .flatMap(pushedAuthorisationRequestService::validateRateLimit)
                .flatMap(pushedAuthorisationRequestService::storeParRequest)
                .tapErr(
                        e -> {
                            submitErrorAuditEvent(e, user);
                            emitFailureMetric(e);
                        })
                .tap(
                        c -> {
                            submitSuccessAuditEvent(c, user);
                            emitSuccessMetric(c);
                        })
                .map(
                        c ->
                                new ParResponse(
                                        c.requestUri(),
                                        configurationService.getParRequestUriExpiry()))
                // Remove any custom params so they are not returned in the response
                .flatMapErr(e -> Result.err(e.setCustomParams(Map.of())))
                .resolve(ApiResponse::created, ApiResponse::badRequest);
    }

    private void attachTracingInformation(APIGatewayProxyRequestEvent input, Context context) {
        ThreadContext.clearMap();
        attachTraceId();
        attachIpAddressAndUserAgentToLogs(input);
        attachLogFieldToLogs(AWS_REQUEST_ID, context.getAwsRequestId());
    }

    private void submitRequestReceivedEvent(TxmaAuditUser user) {
        auditService.submitAuditEventNoPrefix(
                ORCH_PUSHED_AUTHORISATION_REQUEST_RECEIVED, AuditService.UNKNOWN, user);
    }

    private void submitErrorAuditEvent(ErrorObject errorObject, TxmaAuditUser user) {
        auditService.submitAuditEventNoPrefix(
                ORCH_PUSHED_AUTHORISATION_REQUEST_ERROR,
                errorObject.getCustomParams().getOrDefault("client_id", AuditService.UNKNOWN),
                user,
                AuditService.MetadataPair.pair("description", errorObject.getDescription()));
    }

    private void submitSuccessAuditEvent(ParContext context, TxmaAuditUser user) {
        auditService.submitAuditEventNoPrefix(
                ORCH_PUSHED_AUTHORISATION_REQUEST_PARSED,
                context.clientRegistry().getClientID(),
                user);
    }

    private void emitSuccessMetric(ParContext context) {
        metrics.increment(
                PUSHED_AUTHORISATION_REQUEST_RECEIVED.getValue(),
                Map.of(
                        CLIENT.getValue(), context.clientRegistry().getClientID(),
                        CLIENT_NAME.getValue(), context.clientRegistry().getClientName(),
                        ENVIRONMENT.getValue(), configurationService.getEnvironment()));
    }

    private void emitFailureMetric(ErrorObject errorObject) {
        metrics.increment(
                PUSHED_AUTHORISATION_REQUEST_ERROR.getValue(),
                Map.of(
                        CLIENT.getValue(),
                                errorObject.getCustomParams().getOrDefault("client_id", "UNKNOWN"),
                        ERROR_DESCRIPTION.getValue(), errorObject.getDescription(),
                        ENVIRONMENT.getValue(), configurationService.getEnvironment()));
    }
}
