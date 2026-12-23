package uk.gov.di.orchestration.shared.entity;

import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbAttribute;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbBean;
import software.amazon.awssdk.enhanced.dynamodb.mapper.annotations.DynamoDbPartitionKey;

import java.util.Map;

@DynamoDbBean
public class OrchIdentityCredentials {

    public static final String ATTRIBUTE_CLIENT_SESSION_ID = "ClientSessionId";
    public static final String ATTRIBUTE_SUBJECT_ID = "SubjectID";
    public static final String ATTRIBUTE_CORE_IDENTITY_JWT = "CoreIdentityJWT";
    public static final String ATTRIBUTE_TTL = "ttl";
    public static final String ATTRIBUTE_ADDITIONAL_CLAIMS = "AdditionalClaims";
    public static final String ATTRIBUTE_IPV_VOT = "IpvVot";
    public static final String ATTRIBUTE_IPV_CORE_IDENTITY = "IpvCoreIdentity";
    public static final String ATTRIBUTE_SPOT_QUEUED_AT_MS = "SpotQueuedAtMs";

    private String clientSessionId;
    private String subjectID;
    private String coreIdentityJWT;
    private long timeToExist;
    private Map<String, String> additionalClaims;
    private String ipvVot;
    private String ipvCoreIdentity;
    private Long spotQueuedAtMs;

    public OrchIdentityCredentials() {}

    @DynamoDbPartitionKey
    @DynamoDbAttribute(ATTRIBUTE_CLIENT_SESSION_ID)
    public String getClientSessionId() {
        return clientSessionId;
    }

    public void setClientSessionId(String clientSessionId) {
        this.clientSessionId = clientSessionId;
    }

    public OrchIdentityCredentials withClientSessionId(String clientSessionId) {
        this.clientSessionId = clientSessionId;
        return this;
    }

    @DynamoDbAttribute(ATTRIBUTE_SUBJECT_ID)
    public String getSubjectID() {
        return subjectID;
    }

    public void setSubjectID(String subjectID) {
        this.subjectID = subjectID;
    }

    public OrchIdentityCredentials withSubjectID(String subjectID) {
        this.subjectID = subjectID;
        return this;
    }

    @DynamoDbAttribute(ATTRIBUTE_CORE_IDENTITY_JWT)
    public String getCoreIdentityJWT() {
        return coreIdentityJWT;
    }

    public void setCoreIdentityJWT(String coreIdentityJWT) {
        this.coreIdentityJWT = coreIdentityJWT;
    }

    public OrchIdentityCredentials withCoreIdentityJWT(String coreIdentityJWT) {
        this.coreIdentityJWT = coreIdentityJWT;
        return this;
    }

    @DynamoDbAttribute(ATTRIBUTE_TTL)
    public long getTimeToExist() {
        return timeToExist;
    }

    public void setTimeToExist(long timeToExist) {
        this.timeToExist = timeToExist;
    }

    public OrchIdentityCredentials withTimeToExist(long timeToExist) {
        this.timeToExist = timeToExist;
        return this;
    }

    @DynamoDbAttribute(ATTRIBUTE_ADDITIONAL_CLAIMS)
    public Map<String, String> getAdditionalClaims() {
        return additionalClaims;
    }

    public void setAdditionalClaims(Map<String, String> additionalClaims) {
        this.additionalClaims = additionalClaims;
    }

    public OrchIdentityCredentials withAdditionalClaims(Map<String, String> additionalClaims) {
        this.additionalClaims = additionalClaims;
        return this;
    }

    @DynamoDbAttribute(ATTRIBUTE_IPV_VOT)
    public String getIpvVot() {
        return ipvVot;
    }

    public void setIpvVot(String ipvVot) {
        this.ipvVot = ipvVot;
    }

    public OrchIdentityCredentials withIpvVot(String ipvVot) {
        this.ipvVot = ipvVot;
        return this;
    }

    @DynamoDbAttribute(ATTRIBUTE_IPV_CORE_IDENTITY)
    public String getIpvCoreIdentity() {
        return ipvCoreIdentity;
    }

    public void setIpvCoreIdentity(String ipvCoreIdentity) {
        this.ipvCoreIdentity = ipvCoreIdentity;
    }

    public OrchIdentityCredentials withIpvCoreIdentity(String ipvCoreIdentity) {
        this.ipvCoreIdentity = ipvCoreIdentity;
        return this;
    }

    @DynamoDbAttribute(ATTRIBUTE_SPOT_QUEUED_AT_MS)
    public Long getSpotQueuedAtMs() {
        return spotQueuedAtMs;
    }

    public void setSpotQueuedAtMs(Long spotQueuedAtMs) {
        this.spotQueuedAtMs = spotQueuedAtMs;
    }

    public OrchIdentityCredentials withSpotQueuedAtMs(Long spotQueuedAtMs) {
        this.spotQueuedAtMs = spotQueuedAtMs;
        return this;
    }
}
