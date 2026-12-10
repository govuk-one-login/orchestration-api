package uk.gov.di.authentication.oidc.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyResponseEvent;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.logging.log4j.ThreadContext;
import uk.gov.di.authentication.oidc.entity.ParResponse;
import uk.gov.di.orchestration.result.Ok;
import uk.gov.di.orchestration.shared.helpers.ApiResponse;
import uk.gov.di.orchestration.shared.services.ConfigurationService;

import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.LogFieldName.AWS_REQUEST_ID;
import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.attachIpAddressAndUserAgentToLogs;
import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.attachLogFieldToLogs;
import static uk.gov.di.orchestration.shared.helpers.LogLineHelper.attachTraceId;

public class ParHandler
        implements RequestHandler<APIGatewayProxyRequestEvent, APIGatewayProxyResponseEvent> {
    private static final Logger LOG = LogManager.getLogger(ParHandler.class);

    public ParHandler() {
        this(ConfigurationService.getInstance());
    }

    public ParHandler(ConfigurationService configurationService) {}

    @Override
    public APIGatewayProxyResponseEvent handleRequest(
            APIGatewayProxyRequestEvent input, Context context) {
        attachTracingInformation(input, context);
        LOG.info("Par request received");

        return new Ok<>(new ParResponse(" urn:ietf:params:oauth:request_uri:1234", 60))
                .resolve(ApiResponse::ok, ApiResponse::badRequest);
    }

    private void attachTracingInformation(APIGatewayProxyRequestEvent input, Context context) {
        ThreadContext.clearMap();
        attachTraceId();
        attachIpAddressAndUserAgentToLogs(input);
        attachLogFieldToLogs(AWS_REQUEST_ID, context.getAwsRequestId());
    }
}
