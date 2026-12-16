package uk.gov.di.orchestration.shared.entity;

import com.google.gson.annotations.Expose;
import com.google.gson.annotations.SerializedName;

public record CloudfrontViewerTlsDetails(
        // See:
        // https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/adding-cloudfront-headers.html#tls-related-versions
        @Expose @SerializedName("tlsVersion") String tlsVersion,
        @Expose @SerializedName("cipherSuite") String cipherSuite,
        @Expose @SerializedName("handshakeType") String handshakeType,
        @Expose @SerializedName("keyExchange") String keyExchange,
        @Expose @SerializedName("signatureScheme") String signatureScheme,
        @Expose @SerializedName("signaturePublicKeyType") String signaturePublicKeyType) {}
