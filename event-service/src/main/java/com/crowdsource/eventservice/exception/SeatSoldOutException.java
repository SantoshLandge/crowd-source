package com.crowdsource.eventservice.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.CONFLICT)
public class SeatSoldOutException extends RuntimeException {
    public SeatSoldOutException(String message) {
        super(message);
    }
}
