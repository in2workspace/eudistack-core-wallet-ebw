package com.eudistack.ebw.infrastructure.controller.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Body of {@code POST /account/emails/code}. */
public record RequestEmailCodeRequest(@NotBlank @Email @Size(max = 254) String email) {

    @Override
    public String toString() {
        return "RequestEmailCodeRequest[email=[redacted]]";
    }
}
