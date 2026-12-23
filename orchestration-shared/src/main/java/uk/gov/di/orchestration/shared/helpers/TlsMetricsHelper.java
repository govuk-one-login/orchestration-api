package uk.gov.di.orchestration.shared.helpers;

import com.amazonaws.services.lambda.runtime.events.APIGatewayProxyRequestEvent;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import uk.gov.di.orchestration.shared.entity.CloudfrontViewerTlsDetails;
import uk.gov.di.orchestration.shared.services.Metrics;
import uk.gov.di.orchestration.shared.services.SerializationService;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.CIPHER_SUITE;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetricDimensions.TLS_VERSION;
import static uk.gov.di.orchestration.shared.domain.CloudwatchMetrics.TLS_DETAILS;

public class TlsMetricsHelper {
    // See:
    // https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/adding-cloudfront-headers.html#tls-related-versions
    private static final String CLOUDFRONT_VIEWER_TLS_DETAILS_HEADER_NAME =
            "CloudFront-Viewer-TLS-Details";
    private static final SerializationService objectMapper = SerializationService.getInstance();
    private static final Logger LOG = LogManager.getLogger(TlsMetricsHelper.class);

    private TlsMetricsHelper() {} // static class

    public static Optional<CloudfrontViewerTlsDetails> getTlsDetailsFromHeader(
            Map<String, String> headers) {
        var headerValue =
                RequestHeaderHelper.getHeaderValueFromHeadersOpt(
                        headers, CLOUDFRONT_VIEWER_TLS_DETAILS_HEADER_NAME, false);

        if (headerValue.isEmpty()) {
            return Optional.empty();
        }

        try {
            LOG.info(headerValue.get());
            var parsedValue =
                    objectMapper.readValue(headerValue.get(), CloudfrontViewerTlsDetails.class);
            LOG.info(parsedValue);
            return Optional.of(parsedValue);
        } catch (Exception e) {
            LOG.warn(
                    "Malformed {} header present in request",
                    CLOUDFRONT_VIEWER_TLS_DETAILS_HEADER_NAME);
            return Optional.empty();
        }
    }

    public static void emitMetrics(
            APIGatewayProxyRequestEvent event,
            Map<String, String> additionalDimensions,
            Metrics metrics) {
        var tlsDetailsOpt = getTlsDetailsFromHeader(event.getHeaders());

        if (tlsDetailsOpt.isEmpty()) {
            return;
        }

        var dimensions = new HashMap<>(additionalDimensions);
        LOG.info(tlsDetailsOpt.get());

        dimensions.put(TLS_VERSION.name(), tlsDetailsOpt.get().tlsVersion());
        dimensions.put(CIPHER_SUITE.name(), tlsDetailsOpt.get().cipherSuite());
        LOG.info(dimensions);

        try {
            metrics.increment(TLS_DETAILS.name(), dimensions);
        } catch (Exception e) {
            LOG.warn("Failed to emit TLS metrics", e);
        }
    }
}
