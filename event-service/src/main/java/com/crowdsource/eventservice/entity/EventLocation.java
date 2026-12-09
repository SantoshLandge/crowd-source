package com.crowdsource.eventservice.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import lombok.*;

import java.util.Locale;

@Embeddable
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class EventLocation {

    @Column(length = 150)
    private String venueName;

    @Column(length = 100)
    private String city;

    @Column(length = 100)
    private String state;

    @Column(length = 300)
    private String addressLine;

    @Column(length = 20)
    private String postalCode;

    private Double latitude;
    private Double longitude;


    /** Canonical form stored in the DB. Always lowercase, single-spaced, trimmed. Null-safe. */
    public static String toStorage(String raw) {
        if (raw == null) return null;
        String collapsed = raw.trim().replaceAll("\\s+", " ");
        if (collapsed.isEmpty()) return null;
        return collapsed.toLowerCase(Locale.ROOT);
    }

    /** Presentation form for API responses. Title-case each word. Null-safe. */
    public static String toDisplay(String stored) {
        if (stored == null || stored.isBlank()) return null;
        String[] words = stored.trim().split("\\s+");
        StringBuilder sb = new StringBuilder();
        for (String w : words) {
            if (!sb.isEmpty()) sb.append(' ');
            sb.append(Character.toUpperCase(w.charAt(0)))
                    .append(w.substring(1).toLowerCase(Locale.ROOT));
        }
        return sb.toString();
    }
}
