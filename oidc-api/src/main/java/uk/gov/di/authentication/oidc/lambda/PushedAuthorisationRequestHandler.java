package uk.gov.di.authentication.oidc.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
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
    private final Metrics metrics;

    public PushedAuthorisationRequestHandler() {
        this(ConfigurationService.getInstance());
    }

    public PushedAuthorisationRequestHandler(ConfigurationService configurationService) {
        this.configurationService = configurationService;
        this.metrics = new Metrics(configurationService);
        this.pushedAuthorisationRequestService =
                new PushedAuthorisationRequestService(configurationService, metrics);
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
                .flatMap(pushedAuthorisationRequestService::storeParRequest)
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

    private void submitRequestReceivedEvent(TxmaAuditUser user) {}
}
