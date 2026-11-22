package org.com.platform.chaska.documentmanagement.infrastructure.storage.minio;

import io.minio.MinioClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Spring configuration registering {@link MinioClient} when MinIO object storage is enabled.
 */
@Configuration
@ConditionalOnProperty(name = "storage.minio.enabled", havingValue = "true")
public class MinioConfiguration {

    @Bean
    public MinioClient minioClient(MinioStorageProperties properties) {
        MinioClient.Builder builder = MinioClient.builder()
                .endpoint(properties.getEndpoint())
                .credentials(properties.getAccessKey(), properties.getSecretKey());
        if (properties.getRegion() != null && !properties.getRegion().isBlank()) {
            builder.region(properties.getRegion());
        }
        return builder.build();
    }
}

