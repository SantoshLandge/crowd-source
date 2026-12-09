package com.crowdsource.eventservice.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.util.UUID;

@Entity
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Table(name = "event_details")
public class EventDetails {

    @Id
    private UUID eventId;

    @OneToOne(fetch = FetchType.LAZY)
    @MapsId
    @JoinColumn(name = "event_id")
    private Event event;

    @Column(length = 2000)
    private String description;

    // Populated when eventType == ONLINE
    @Column(length = 500)
    private String meetingUrl;

    @Column(length = 500)
    private String accessInstructions;

    @JdbcTypeCode(SqlTypes.JSON)
//    @Column(name = "metadata")
    @Column(columnDefinition = "jsonb")
    private String metadata;

    @Column(length = 500)
    private String rejectionReason;

}
