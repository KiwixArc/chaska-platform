package org.com.platform.chaska.documentmanagement.infrastructure.storage.minio;

import lombok.Getter;
import lombok.Setter;
import org.com.platform.chaska.documentmanagement.domain.model.valueobjects.WormRetentionMode;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * Typed configuration properties for MinIO S3 WORM Object Lock persistence.
 */
@Getter
@Setter
@Component
@ConfigurationProperties(prefix = "storage.minio")
public class MinioStorageProperties {

    private boolean enabled = true;
    private String endpoint = "http://localhost:9000";
    private String accessKey = "";
    private String secretKey = "";
    private String bucket = "chasca-documents-worm";
    private String region = "us-east-1";
    private boolean autoCreateBucket = true;
    private WormRetentionMode defaultRetentionMode = WormRetentionMode.COMPLIANCE;
}

