package com.eudistack.ebw.application.workflow;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;

/** The addresses a security notice goes to: every email of the account once (ignoring case), notices email first. */
final class AccountAddresses {

    private AccountAddresses() {}

    static List<String> of(String noticesEmail, List<String> emails) {
        var addresses = new LinkedHashMap<String, String>();
        addresses.put(noticesEmail.toLowerCase(Locale.ROOT), noticesEmail);
        emails.forEach(email -> addresses.putIfAbsent(email.toLowerCase(Locale.ROOT), email));
        return List.copyOf(addresses.values());
    }
}
