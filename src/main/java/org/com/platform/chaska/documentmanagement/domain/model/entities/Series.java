package org.com.platform.chaska.documentmanagement.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;

import java.util.Objects;

/**
 * Archival classification series catalog entry (ISO 15489-1).
 */
@Entity
@Table(name = "series")
@Getter
@ToString
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class Series {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "series_id", nullable = false, unique = true)
    private Integer seriesId;

    @NotBlank
    @Column(name = "series_name", nullable = false, unique = true)
    private String seriesName;

    public static Series create(String seriesName) {
        if (seriesName == null || seriesName.isBlank()) {
            throw new IllegalArgumentException("Series name must not be blank");
        }
        Series series = new Series();
        series.seriesName = Objects.requireNonNull(seriesName).trim();
        return series;
    }
}

