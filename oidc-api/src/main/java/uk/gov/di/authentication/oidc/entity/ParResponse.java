package uk.gov.di.authentication.oidc.entity;

import com.google.gson.annotations.Expose;
import com.google.gson.annotations.SerializedName;

public record ParResponse(
        @Expose @SerializedName("request_uri") String requestUri,
        @Expose @SerializedName("expires_in") Integer expiresIn) {}
