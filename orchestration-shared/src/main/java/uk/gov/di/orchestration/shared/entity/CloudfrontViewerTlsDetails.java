package uk.gov.di.orchestration.shared.entity;

import com.google.gson.annotations.SerializedName;

public record CloudfrontViewerTlsDetails(
        // See:
        // https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/adding-cloudfront-headers.html#tls-related-versions
        @SerializedName("tlsVersion") String tlsVersion,
        @SerializedName("cipherSuite") String cipherSuite,
        @SerializedName("handshakeType") String handshakeType,
        @SerializedName("keyExchange") String keyExchange,
        @SerializedName("signatureScheme") String signatureScheme,
        @SerializedName("signaturePublicKeyType") String signaturePublicKeyType) {}
