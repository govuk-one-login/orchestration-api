package uk.gov.di.authentication.oidc.lambda;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import uk.gov.di.orchestration.shared.services.ConfigurationService;

import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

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
        assertTrue(Objects.isNull(response));
    }

    private APIGatewayProxyRequestEvent createEvent() {
        return new APIGatewayProxyRequestEvent();
    }
}
