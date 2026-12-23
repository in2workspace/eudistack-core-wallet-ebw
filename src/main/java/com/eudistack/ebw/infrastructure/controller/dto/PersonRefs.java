package com.eudistack.ebw.infrastructure.controller.dto;

/** The shape of the opaque person reference the portal sends (C3): 16 to 128 URL-safe characters. */
final class PersonRefs {

    static final String PATTERN = "[A-Za-z0-9_-]{16,128}";

    private PersonRefs() {}
}
