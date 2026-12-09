package uk.gov.di.orchestration.shared.services;

import software.amazon.awssdk.services.dynamodb.model.AttributeValue;
import software.amazon.awssdk.services.dynamodb.model.UpdateItemRequest;
import uk.gov.di.orchestration.shared.entity.OrchIdentityCredentials;
import uk.gov.di.orchestration.shared.helpers.NowHelper;

import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;

public class DynamoIdentityService extends BaseDynamoService<OrchIdentityCredentials> {

    private final long timeToExist;

    public DynamoIdentityService(ConfigurationService configurationService) {
        super(
                OrchIdentityCredentials.class,
                "Orch-Identity-Credentials",
                configurationService,
                true);
        this.timeToExist = configurationService.getAccessTokenExpiry();
    }

    public OrchIdentityCredentials addCoreIdentityJWT(
            String clientSessionId, String subjectID, String coreIdentityJWT) {
        var identityCredentials =
                get(clientSessionId)
                        .orElse(new OrchIdentityCredentials())
                        .withClientSessionId(clientSessionId)
                        .withSubjectID(subjectID)
                        .withCoreIdentityJWT(coreIdentityJWT)
                        .withTimeToExist(
                                NowHelper.nowPlus(timeToExist, ChronoUnit.SECONDS)
                                        .toInstant()
                                        .getEpochSecond());
        update(identityCredentials);
        return identityCredentials;
    }

    public OrchIdentityCredentials updateWithCoreIdentityJWT(
            String clientSessionId, String subjectID, String coreIdentityJWT) {

        var updateItemRequest =
                UpdateItemRequest.builder()
                        .key(
                                Map.of(
                                        OrchIdentityCredentials.ATTRIBUTE_CLIENT_SESSION_ID,
                                        AttributeValue.createS(clientSessionId)))
                        .updateExpression(
                                "SET #coreIdentityJWT = :coreIdentityJwt, #subjectId = :subjectId")
                        .expressionAttributeNames(
                                Map.of(
                                        "#coreIdentityJWT",
                                        OrchIdentityCredentials.ATTRIBUTE_CORE_IDENTITY_JWT,
                                        OrchIdentityCredentials.ATTRIBUTE_SUBJECT_ID,
                                        "#subjectId"))
                        .expressionAttributeValues(
                                Map.of(
                                        ":coreIdentityJwt",
                                        AttributeValue.createS(coreIdentityJWT),
                                        ":subjectId",
                                        AttributeValue.createS(subjectID)));
        return updateWithExpressionAndReturnNew(updateItemRequest.build());
    }

    public Optional<OrchIdentityCredentials> getIdentityCredentials(String clientSessionId) {
        return get(clientSessionId)
                .filter(t -> t.getTimeToExist() > NowHelper.now().toInstant().getEpochSecond());
    }

    public void deleteIdentityCredentials(String clientSessionId) {
        delete(clientSessionId);
    }

    public void saveIdentityClaims(
            String clientSessionId,
            String subjectID,
            Map<String, String> additionalClaims,
            String ipvVot,
            String ipvCoreIdentity,
            Long spotQueuedAt) {
        var identityCredentials =
                new OrchIdentityCredentials()
                        .withClientSessionId(clientSessionId)
                        .withSubjectID(subjectID)
                        .withAdditionalClaims(additionalClaims)
                        .withIpvVot(ipvVot)
                        .withIpvCoreIdentity(ipvCoreIdentity)
                        .withSpotQueuedAtMs(spotQueuedAt)
                        .withTimeToExist(
                                NowHelper.nowPlus(timeToExist, ChronoUnit.SECONDS)
                                        .toInstant()
                                        .getEpochSecond());
        put(identityCredentials);
    }
}
