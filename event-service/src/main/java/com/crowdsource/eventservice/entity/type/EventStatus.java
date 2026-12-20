package com.crowdsource.eventservice.entity.type;

public enum EventStatus {
    DRAFT,
    PENDING,
    APPROVED,
    LIVE,
    FINISHED,
    CANCELLED;

    public boolean canTransitionTo(EventStatus target) {
        return switch (this) {
            case DRAFT -> target == PENDING;
            case PENDING -> target == APPROVED || target == DRAFT || target == CANCELLED;
            case APPROVED -> target == LIVE || target == CANCELLED;
            case LIVE -> target == FINISHED || target == CANCELLED;
            case FINISHED, CANCELLED -> false;
        };
    }
}
