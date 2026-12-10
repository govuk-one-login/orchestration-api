package uk.gov.di.authentication.oidc.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import uk.gov.di.authentication.oidc.entity.ParResponse;
import uk.gov.di.orchestration.shared.services.ConfigurationService;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.mockito.Mockito.mock;
import static uk.gov.di.orchestration.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasJsonBody;
import static uk.gov.di.orchestration.sharedtest.matchers.APIGatewayProxyResponseEventMatcher.hasStatus;

public class ParHandlerTest {
    private final ConfigurationService mockConfigService = mock(ConfigurationService.class);
    private static final Context mockContext = mock(Context.class);
    private ParHandler parHandler;

    @BeforeEach
    void setup() {
        parHandler = new ParHandler(mockConfigService);
    }

    @Test
    void itReturnsNull() {
        var response = parHandler.handleRequest(createEvent(), mockContext);
        assertThat(response, hasStatus(200));
        assertThat(
                response,
                hasJsonBody(new ParResponse(" urn:ietf:params:oauth:request_uri:1234", 60)));
    }

    private APIGatewayProxyRequestEvent createEvent() {
        return new APIGatewayProxyRequestEvent();
    }
}
