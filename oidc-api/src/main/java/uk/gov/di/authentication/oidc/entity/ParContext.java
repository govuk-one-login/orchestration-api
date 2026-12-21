package uk.gov.di.authentication.oidc.entity;

import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import uk.gov.di.orchestration.shared.entity.ClientRegistry;

import java.util.Map;

public record ParContext(
        String rawBody,
        Map<String, String> headers,
        Map<String, String> body,
        ClientRegistry clientRegistry,
        AuthenticationRequest authenticationRequest,
        String requestUri) {

    public static ParContext from(APIGatewayProxyRequestEvent input) {
        return new ParContext(input.getBody(), input.getHeaders(), null, null, null, null);
    }

    public ParContext withBody(Map<String, String> body) {
        return new ParContext(
                rawBody, headers, body, clientRegistry, authenticationRequest, requestUri);
    }

    public ParContext withClientRegistry(ClientRegistry clientRegistry) {
        return new ParContext(
                rawBody, headers, body, clientRegistry, authenticationRequest, requestUri);
    }

    public ParContext withAuthenticationRequest(AuthenticationRequest authenticationRequest) {
        return new ParContext(
                rawBody, headers, body, clientRegistry, authenticationRequest, requestUri);
    }

    public ParContext withRequestUri(String requestUri) {
        return new ParContext(
                rawBody, headers, body, clientRegistry, authenticationRequest, requestUri);
    }
}
