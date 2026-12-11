package uk.gov.di.authentication.oidc.services;

import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.OAuth2Error;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import uk.gov.di.authentication.oidc.entity.ClientRateLimitConfig;
import uk.gov.di.authentication.oidc.entity.ParContext;
import uk.gov.di.authentication.oidc.entity.SlidingWindowAlgorithm;
import uk.gov.di.authentication.oidc.exceptions.InvalidAuthorizeRequestException;
import uk.gov.di.authentication.oidc.validators.RequestObjectAuthorizeValidator;
import uk.gov.di.orchestration.result.Err;
import uk.gov.di.orchestration.result.Ok;
import uk.gov.di.orchestration.result.Result;
import uk.gov.di.orchestration.shared.api.OidcAPI;
import uk.gov.di.orchestration.shared.entity.ClientRegistry;
import uk.gov.di.orchestration.shared.exceptions.ClientSignatureValidationException;
import uk.gov.di.orchestration.shared.exceptions.JwksException;
import uk.gov.di.orchestration.shared.exceptions.TokenAuthInvalidException;
import uk.gov.di.orchestration.shared.helpers.NowHelper;
import uk.gov.di.orchestration.shared.helpers.RequestBodyHelper;
import uk.gov.di.orchestration.shared.services.ClientSignatureValidationService;
import uk.gov.di.orchestration.shared.services.ConfigurationService;
import uk.gov.di.orchestration.shared.services.DynamoClientService;
import uk.gov.di.orchestration.shared.services.Metrics;
import uk.gov.di.orchestration.shared.validation.PrivateKeyJwtClientAuthValidator;

import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

import static com.nimbusds.oauth2.sdk.OAuth2Error.UNAUTHORIZED_CLIENT_CODE;

public class PushedAuthorisationRequestService {

    private static final Logger LOG = LogManager.getLogger(PushedAuthorisationRequestService.class);
    private final PrivateKeyJwtClientAuthValidator privateKeyJwtClientAuthValidator;
    private final DynamoClientService dynamoClientService;
    private final ClientSignatureValidationService clientSignatureValidationService;
    private final RequestObjectAuthorizeValidator requestObjectAuthorizeValidator;
    private final OidcAPI oidcAPI;
    private final RateLimitService rateLimitService;
    private final ParRequestStorageService parRequestStorageService;

    public PushedAuthorisationRequestService(
            ConfigurationService configurationService, Metrics metrics) {
        this.dynamoClientService = new DynamoClientService(configurationService);
        this.clientSignatureValidationService =
                new ClientSignatureValidationService(configurationService);
        this.privateKeyJwtClientAuthValidator =
                new PrivateKeyJwtClientAuthValidator(
                        dynamoClientService, clientSignatureValidationService);
        this.oidcAPI = new OidcAPI(configurationService);
        this.requestObjectAuthorizeValidator =
                new RequestObjectAuthorizeValidator(
                        configurationService,
                        dynamoClientService,
                        new IPVCapacityService(configurationService),
                        oidcAPI,
                        clientSignatureValidationService,
                        new NowHelper.NowClock(Clock.systemUTC()));
        this.rateLimitService =
                new RateLimitService(new SlidingWindowAlgorithm(configurationService), metrics);
        this.parRequestStorageService = new ParRequestStorageService(configurationService);
    }

    public PushedAuthorisationRequestService(
            DynamoClientService dynamoClientService,
            ClientSignatureValidationService clientSignatureValidationService,
            PrivateKeyJwtClientAuthValidator privateKeyJwtClientAuthValidator,
            OidcAPI oidcApi,
            RequestObjectAuthorizeValidator requestObjectAuthorizeValidator,
            RateLimitService rateLimitService,
            ParRequestStorageService parRequestStorageService) {
        this.dynamoClientService = dynamoClientService;
        this.clientSignatureValidationService = clientSignatureValidationService;
        this.privateKeyJwtClientAuthValidator = privateKeyJwtClientAuthValidator;
        this.oidcAPI = oidcApi;
        this.requestObjectAuthorizeValidator = requestObjectAuthorizeValidator;
        this.rateLimitService = rateLimitService;
        this.parRequestStorageService = parRequestStorageService;
    }

    public Result<ParContext, ErrorObject> parseRequestBody(ParContext context) {
        try {
            return new Ok<>(
                    context.withBody(RequestBodyHelper.parseRequestBody(context.rawBody())));
        } catch (Exception e) {
            LOG.warn("Failed to parse pushed authorization request body", e);
            return new Err<>(
                    new ErrorObject(
                            OAuth2Error.INVALID_REQUEST_CODE, "Request could not be parsed"));
        }
    }

    public Result<ParContext, ErrorObject> validateParRequest(ParContext context) {
        // assumption here is request must be a JAR and contain private_key_jwt
        var request = context.body();
        var missingParamsResponse =
                new ErrorObject(OAuth2Error.INVALID_REQUEST_CODE, "Request missing parameters");

        if (!request.containsKey("client_id")) {
            return new Err<>(missingParamsResponse);
        }

        if (!request.containsKey("client_assertion_type")
                || !Objects.equals(
                        request.get("client_assertion_type"),
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")) {
            return new Err<>(missingParamsResponse);
        }

        if (!request.containsKey("client_assertion")) {
            return new Err<>(missingParamsResponse);
        }

        if (!request.containsKey("request")) {
            return new Err<>(missingParamsResponse);
        }

        return new Ok<>(context);
    }

    public Result<ParContext, ErrorObject> validateClientAuthentication(ParContext context) {
        try {
            ClientRegistry clientRegistry =
                    privateKeyJwtClientAuthValidator
                            .validateTokenAuthAndReturnClientRegistryIfValid(
                                    context.rawBody(), context.headers());
            return new Ok<>(context.withClientRegistry(clientRegistry));
        } catch (TokenAuthInvalidException e) {
            LOG.warn("Invalid client authentication", e);
            return new Err<>(e.getErrorObject());
        }
    }

    public Result<ParContext, ErrorObject> parseAuthenticationRequest(ParContext context) {
        Map<String, List<String>> requestParameters =
                new HashMap<>(
                        context.body().entrySet().stream()
                                .collect(
                                        Collectors.toMap(
                                                Map.Entry::getKey,
                                                entry -> List.of(entry.getValue()))));
        // We need to remove these as they are not relevant to the authentication request
        requestParameters.remove("client_assertion");
        requestParameters.remove("client_assertion_type");

        try {
            return new Ok<>(
                    context.withAuthenticationRequest(
                            AuthenticationRequest.parse(requestParameters)));
        } catch (ParseException e) {
            LOG.warn("Failed to parse authentication request from PAR request", e);
            return new Err<>(
                    errorObjectWithClientId(
                            OAuth2Error.INVALID_REQUEST_CODE,
                            "Failed to parse authentication request",
                            context.clientRegistry().getClientID()));
        }
    }

    public Result<ParContext, ErrorObject> validateAuthenticationRequest(ParContext context) {
        try {
            var validationOpt =
                    requestObjectAuthorizeValidator.validate(
                            context.authenticationRequest(), oidcAPI.parUri());

            if (validationOpt.isPresent()) {
                return new Err<>(validationOpt.get().errorObject());
            }

            if (!context.clientRegistry().isActive()) {
                LOG.error("Client configured as not active in Client Registry");
                return new Err<>(
                        errorObjectWithClientId(
                                UNAUTHORIZED_CLIENT_CODE,
                                "client deactivated",
                                context.clientRegistry().getClientID()));
            }

            if (context.clientRegistry().isDeprecated()) {
                LOG.error("Client configured as deprecated in Client Registry");
                return new Err<>(
                        errorObjectWithClientId(
                                UNAUTHORIZED_CLIENT_CODE,
                                "client deprecated",
                                context.clientRegistry().getClientID()));
            }

            return new Ok<>(context);
        } catch (JwksException e) {
            return new Err<>(
                    errorObjectWithClientId(
                            OAuth2Error.INVALID_REQUEST_CODE,
                            e.getMessage(),
                            context.clientRegistry().getClientID()));
        } catch (ClientSignatureValidationException | InvalidAuthorizeRequestException e) {
            return new Err<>(
                    errorObjectWithClientId(
                            OAuth2Error.INVALID_REQUEST.getCode(),
                            OAuth2Error.INVALID_REQUEST.getDescription(),
                            context.clientRegistry().getClientID()));
        }
    }

    public Result<ParContext, ErrorObject> validateRateLimit(ParContext context) {
        var rateLimitDecision =
                rateLimitService.getClientRateLimitDecision(
                        ClientRateLimitConfig.fromClientRegistry(context.clientRegistry()));

        if (rateLimitDecision.hasExceededRateLimit()) {
            switch (rateLimitDecision.getAction()) {
                case RETURN_TO_RP -> {
                    return new Err<>(
                            errorObjectWithClientId(
                                    OAuth2Error.TEMPORARILY_UNAVAILABLE_CODE,
                                    OAuth2Error.TEMPORARILY_UNAVAILABLE.getDescription(),
                                    context.clientRegistry().getClientID()));
                }
                case NONE -> {
                    // No Action
                }
            }
        }
        return Result.ok(context);
    }

    public Result<ParContext, ErrorObject> storeParRequest(ParContext context) {
        LOG.info("Storing PAR request");
        var requestUri = parRequestStorageService.storeParRequest(context);
        return requestUri.map(context::withRequestUri);
    }

    private ErrorObject errorObjectWithClientId(
            String errorCode, String description, String clientId) {
        return new ErrorObject(errorCode, description, 400, null, Map.of("client_id", clientId));
    }
}
