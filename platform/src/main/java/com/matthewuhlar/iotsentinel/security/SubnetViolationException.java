package com.matthewuhlar.iotsentinel.security;

public class SubnetViolationException extends IllegalArgumentException {

    public SubnetViolationException(String message) {
        super(message);
    }
}
