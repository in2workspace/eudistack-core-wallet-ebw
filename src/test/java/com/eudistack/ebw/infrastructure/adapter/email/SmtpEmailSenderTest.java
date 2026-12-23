package com.eudistack.ebw.infrastructure.adapter.email;

import com.eudistack.ebw.domain.model.AccountCompleteNotice;
import com.eudistack.ebw.domain.model.AccountCreatedNotice;
import com.eudistack.ebw.domain.model.AccountEmailNotice;
import com.eudistack.ebw.domain.model.EmailSettings;
import com.eudistack.ebw.domain.model.NewDeviceNotice;
import com.eudistack.ebw.domain.model.NewPasskeyNotice;
import com.eudistack.ebw.domain.model.OnboardingAlert;
import com.eudistack.ebw.domain.model.ReactorContextKeys;
import com.eudistack.ebw.domain.model.audit.AuditEntry;
import com.eudistack.ebw.domain.model.audit.AuditResult;
import com.eudistack.ebw.domain.repository.TenantRegistryRepository;
import com.eudistack.ebw.domain.service.EmailSettingsService;
import com.eudistack.ebw.domain.service.TenantConfigService;
import com.eudistack.ebw.infrastructure.adapter.audit.ExternalSystemAccessRecorder;
import com.eudistack.ebw.infrastructure.adapter.audit.RecordingAuditTrail;
import com.eudistack.ebw.infrastructure.adapter.properties.EmailBrandingProperties;
import com.eudistack.ebw.infrastructure.adapter.properties.EmailBrandingProperties.SocialLink;
import com.eudistack.ebw.infrastructure.adapter.properties.EmailBrandingProperties.TenantEmailBranding;
import com.eudistack.ebw.infrastructure.adapter.properties.OtpProperties;
import jakarta.mail.Address;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeBodyPart;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.internet.MimeMultipart;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSender;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link SmtpEmailSender}: the content of the wireframes of EUD-8 and EUD-15, in the language the
 * caller chooses (es, ca, en; FR-38), with the dates in the tenant's {@code ebw.timezone} and the tenant's branding.
 */
class SmtpEmailSenderTest {

    private static final String TO = "user@example.com";
    private static final Locale ES = Locale.of("es");
    private static final Locale CA = Locale.of("ca");
    /** 09:42 UTC is 10:42 in Madrid on that date (CET). */
    private static final Instant AT = Instant.parse("2026-10-30T09:42:00Z");
    private static final String DEVICES = "https://cgcom.eudistack.net/wallet/tabs/devices";

    private JavaMailSender mailSender;
    private TenantRegistryRepository tenantRegistryRepository;
    private EmailSettingsService emailSettingsService;
    private final RecordingAuditTrail auditTrail = new RecordingAuditTrail();
    private SmtpEmailSender sender;

    @BeforeEach
    void setUp() {
        mailSender = mock(JavaMailSender.class);
        when(mailSender.createMimeMessage()).thenAnswer(inv -> new MimeMessage(Session.getInstance(new Properties())));

        TenantConfigService tenantConfigService = mock(TenantConfigService.class);
        when(tenantConfigService.getStringOrDefault(eq("ebw.mail_from"), anyString()))
                .thenReturn(Mono.just("wallet@dome.example"));

        emailSettingsService = mock(EmailSettingsService.class);
        when(emailSettingsService.current()).thenReturn(Mono.just(EmailSettings.DEFAULTS));

        tenantRegistryRepository = mock(TenantRegistryRepository.class);

        var branding = new EmailBrandingResolver(new EmailBrandingProperties("https://assets.example.com/tenants", Map.of(
                "dome", new TenantEmailBranding(true, true, List.of(new SocialLink("github", "https://github.com/dome"))))));

        sender = new SmtpEmailSender(mailSender, VerificationCodeEmailTemplateTest.engine(), messageSource(),
                tenantConfigService, emailSettingsService, tenantRegistryRepository, branding,
                new ExternalSystemAccessRecorder(auditTrail), new OtpProperties(6, Duration.ofMinutes(15), 5),
                "noreply@eudistack.com");
    }

    /** As configured in application.yaml (spring.messages). */
    static ResourceBundleMessageSource messageSource() {
        ResourceBundleMessageSource messageSource = new ResourceBundleMessageSource();
        messageSource.setBasename("messages");
        messageSource.setDefaultEncoding("UTF-8");
        messageSource.setFallbackToSystemLocale(false);
        messageSource.setAlwaysUseMessageFormat(true);
        return messageSource;
    }

    // --- Código de acceso ---

    @Test
    void sendOtp_brandedTenant_namesTheTenantInTheSubjectAndAttachesItsSocialIcons() throws Exception {
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));

        MimeMessage message = send("dome", ES);

        assertThat(message.getSubject()).isEqualTo("Tu código para entrar en DOME");
        assertThat(message.getFrom()).extracting(Address::toString).containsExactly("wallet@dome.example");
        assertThat(message.getAllRecipients()).extracting(Address::toString).containsExactly(TO);
        assertThat(htmlOf(message))
                .contains(">123456</span>")
                .contains("Tu código es:")
                .contains("Caduca en 15 minutos.")
                .contains("Sin el código, nadie puede entrar.")
                .contains("https://assets.example.com/tenants/dome/email/logo.png")
                .contains("cid:icon-github.png")
                .doesNotContain("Revisar mis móviles y ordenadores");
        assertThat(contentIds(message)).containsExactly("<icon-github.png>");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "ca|El teu codi per entrar a DOME|Caduca d&#39;aquí a 15 minuts.|Sense el codi, ningú no pot entrar.",
            "en|Your code to sign in to DOME|It expires in 15 minutes.|Nobody can sign in without the code."})
    // Thymeleaf writes an apostrophe as &#39;
    void sendOtp_languageOfTheRequest_isWrittenInIt(String language, String subject, String hint, String footer)
            throws Exception {
        // AC-32 of EUD-8: a Wallet App in Catalan gets the code in Catalan
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));

        MimeMessage message = send("dome", Locale.of(language));

        assertThat(message.getSubject()).isEqualTo(subject);
        assertThat(htmlOf(message)).contains(hint).contains(footer).contains("lang=\"" + language + "\"");
    }

    @Test
    void sendOtp_unregisteredTenantWithoutBranding_fallsBackToTheTenantIdAndHasNoImages() throws Exception {
        when(tenantRegistryRepository.findDisplayName("sandbox")).thenReturn(Mono.empty());

        MimeMessage message = send("sandbox", ES);

        assertThat(message.getSubject()).isEqualTo("Tu código para entrar en sandbox");
        assertThat(htmlOf(message)).doesNotContain("<img");
        assertThat(contentIds(message)).isEmpty();
    }

    // --- Passkey nueva ---

    @Test
    void sendNewPasskeyNotice_holder_getsTheDateInTheTenantZoneAndTheDevicesButton() throws Exception {
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));

        MimeMessage message = capture(sender.sendNewPasskeyNotice(TO, new NewPasskeyNotice(AT, DEVICES), ES), "dome");

        assertThat(message.getSubject()).isEqualTo("Se ha añadido una llave de acceso a tu cartera");
        assertThat(htmlOf(message))
                .contains("El 30/10/2026 a las 10:42 se añadió una llave de acceso nueva a tu cartera.")
                .contains("Si no, entra en tu cartera y revisa tus móviles y ordenadores.")
                .contains("href=\"" + DEVICES + "\"")
                .contains("Revisar mis móviles y ordenadores")
                .contains("cid:icon-github.png");
    }

    @Test
    void sendNewPasskeyNotice_tenantWithoutWalletUrl_goesWithoutTheButton() throws Exception {
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));

        MimeMessage message = capture(sender.sendNewPasskeyNotice(TO, new NewPasskeyNotice(AT, null), ES), "dome");

        assertThat(htmlOf(message)).doesNotContain("Revisar mis móviles y ordenadores").doesNotContain("href=\"https://cgcom");
    }

    @Test
    void sendNewPasskeyNotice_otherTimeZone_writesTheDateInIt() throws Exception {
        // EUD-8 design §2.8: dates in ebw.timezone of the tenant
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));
        when(emailSettingsService.current())
                .thenReturn(Mono.just(new EmailSettings("es", ZoneId.of("Atlantic/Canary"))));

        MimeMessage message = capture(sender.sendNewPasskeyNotice(TO, new NewPasskeyNotice(AT, DEVICES), ES), "dome");

        assertThat(htmlOf(message)).contains("El 30/10/2026 a las 09:42");
    }

    // --- Alta completa ---

    @Test
    void sendAccountCompleteNotice_firstDevice_namesTheDeviceWithoutLinks() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendAccountCompleteNotice(TO,
                new AccountCompleteNotice(AT, "iPhone · Safari"), ES), "cgcom");

        assertThat(message.getSubject()).isEqualTo("Tu cartera digital de CGCOM está lista");
        assertThat(htmlOf(message))
                .contains("Creaste tu cartera digital el 30/10/2026 a las 10:42, en «iPhone · Safari».")
                .contains("Puedes ver tus móviles y ordenadores en Ajustes, Dispositivos.")
                .doesNotContain("Revisar mis móviles y ordenadores")
                .doesNotContain("<a ");
    }

    @Test
    void sendAccountCompleteNotice_nameWithMarkup_isEscaped() throws Exception {
        // The name is typed in the Wallet App: it is text, never markup
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendAccountCompleteNotice(TO,
                new AccountCompleteNotice(AT, "<a href=\"https://evil.example\">x</a>"), ES), "cgcom");

        assertThat(htmlOf(message)).doesNotContain("<a href=\"https://evil.example\">").contains("&lt;a href=");
    }

    // --- Dispositivo nuevo ---

    @Test
    void sendNewDeviceNotice_withoutPasskey_namesTheDeviceAndLinksToDevices() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendNewDeviceNotice(TO,
                new NewDeviceNotice(AT, "Windows · Edge", false, DEVICES), ES), "cgcom");

        assertThat(message.getSubject()).isEqualTo("Nuevo móvil u ordenador en tu cartera");
        assertThat(htmlOf(message))
                .contains("El 30/10/2026 a las 10:42 se añadió «Windows · Edge» a tu cartera.")
                .contains("Si has sido tú, no tienes que hacer nada. Si no, quítale el acceso.")
                .contains("href=\"" + DEVICES + "\"")
                .doesNotContain("Para entrar, se creó también una llave de acceso nueva");
    }

    @Test
    void sendNewDeviceNotice_passkeyAddedInTheSession_saysSoInTheSameEmail() throws Exception {
        // EUD-8 FR-10: one email, the new-device one with the passkey line
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendNewDeviceNotice(TO,
                new NewDeviceNotice(AT, "Windows · Edge", true, DEVICES), CA), "cgcom");

        assertThat(message.getSubject()).isEqualTo("Nou mòbil o ordinador a la teva cartera");
        assertThat(htmlOf(message))
                .contains("es va afegir «Windows · Edge» a la teva cartera.")
                .contains("Per entrar, es va crear també una clau d&#39;accés nova.")
                .contains("Si no, treu-li l&#39;accés.")
                .contains("Revisar els meus mòbils i ordinadors");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "es|No he sido yo|Si no has pedido una copia de una credencial, pide a su emisor que la revoque.",
            "ca|No he estat jo|Si no has demanat una còpia d&#39;una credencial, demana al seu emissor que la revoqui.",
            "en|It was not me|If you did not ask for a copy of a credential, ask its issuer to revoke it."})
    void sendNewDeviceNotice_withLink_hasTheNotMeLinkAndTheIssuerSentence(String language, String button,
                                                                          String sentence) throws Exception {
        // D3: the link and the sentence, in every language of the templates
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendNewDeviceNotice(TO, new NewDeviceNotice(AT, "Windows · Edge", false,
                DEVICES, "https://cgcom.eudistack.net/wallet/not-me#tok", Instant.parse("2026-12-25T09:42:00Z")),
                Locale.of(language)), "cgcom");

        assertThat(htmlOf(message)).doesNotContain("??")
                .contains("href=\"https://cgcom.eudistack.net/wallet/not-me#tok\"")
                .contains(button)
                .contains(sentence);
    }

    @Test
    void sendNewDeviceNotice_withoutLink_hasNoNotMeLinkNorSentence() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendNewDeviceNotice(TO,
                new NewDeviceNotice(AT, "Windows · Edge", false, DEVICES), ES), "cgcom");

        assertThat(htmlOf(message)).doesNotContain("No he sido yo").doesNotContain("copia de una credencial");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "es|No he sido yo|Si no has pedido una copia de una credencial, pide a su emisor que la revoque.",
            "ca|No he estat jo|Si no has demanat una còpia d&#39;una credencial, demana al seu emissor que la revoqui.",
            "en|It was not me|If you did not ask for a copy of a credential, ask its issuer to revoke it."})
    void sendAccountEmailNotice_addedWithLink_hasTheNotMeLinkAndTheIssuerSentence(String language, String button,
                                                                                String sentence) throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendAccountEmailNotice(TO, new AccountEmailNotice(
                AccountEmailNotice.Kind.ADDED, "n***@example.com", AT, "https://cgcom.eudistack.net/wallet/not-me#tok",
                Instant.parse("2026-12-25T09:42:00Z")), Locale.of(language)), "cgcom");

        assertThat(htmlOf(message)).doesNotContain("??")
                .contains("href=\"https://cgcom.eudistack.net/wallet/not-me#tok\"")
                .contains(button)
                .contains(sentence);
    }

    @Test
    void sendAccountEmailNotice_removed_hasNoNotMeLink() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendAccountEmailNotice(TO, new AccountEmailNotice(
                AccountEmailNotice.Kind.REMOVED, "n***@example.com", AT), ES), "cgcom");

        assertThat(htmlOf(message)).doesNotContain("No he sido yo").doesNotContain("copia de una credencial");
    }

    @Test
    void sendAccountCreatedNotice_holder_hasTheIssuerSentence() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var notice = new AccountCreatedNotice(AT, "https://cgcom.eudistack.net/not-me#tok",
                Instant.parse("2026-11-06T09:42:00Z"), true, "iPhone · Safari", "https://cgcom.eudistack.net", 0);

        MimeMessage message = capture(sender.sendAccountCreatedNotice("ana@cgcom.es", notice, ES), "cgcom");

        assertThat(htmlOf(message))
                .contains("Si no has pedido una copia de una credencial, pide a su emisor que la revoque.");
    }

    @ParameterizedTest
    @CsvSource({"ca", "en"})
    void sendNewDeviceNotice_otherLanguages_leaveNoKeyUnresolved(String language) throws Exception {
        // Thymeleaf writes a missing key as ??key_locale??: the email must not ship one in any language
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));

        MimeMessage message = capture(sender.sendNewDeviceNotice(TO,
                new NewDeviceNotice(AT, "Windows · Edge", true, DEVICES), Locale.of(language)), "cgcom");

        assertThat(message.getSubject()).doesNotContain("??");
        assertThat(htmlOf(message)).doesNotContain("??").contains("lang=\"" + language + "\"");
    }

    // --- Cuenta nueva (alta con ticket) ---

    @Test
    void sendAccountCreatedNotice_holder_getsTheDateTheDeviceAndTheLinkWithoutTheSystem() throws Exception {
        // FR-29 and EUD-15 AC-09: the new-account email carries the name of the device
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var notice = new AccountCreatedNotice(AT, "https://cgcom.eudistack.net/not-me#tok",
                Instant.parse("2026-11-06T09:42:00Z"), true, "iPhone · Safari", "https://cgcom.eudistack.net", 0);

        MimeMessage message = capture(sender.sendAccountCreatedNotice("ana@cgcom.es", notice, ES), "cgcom");

        assertThat(message.getSubject()).isEqualTo("Tu cartera digital de CGCOM está lista");
        assertThat(htmlOf(message))
                .contains("Creaste tu cartera digital el 30/10/2026 a las 10:42, en «iPhone · Safari».")
                .contains("No he sido yo")
                .contains("href=\"https://cgcom.eudistack.net/not-me#tok\"")
                .contains("El enlace caduca el 06/11/2026.")
                // UX CGCOM, punto 5: how to come back to the wallet, with its address written out
                .contains("Abrir mi cartera")
                .contains("href=\"https://cgcom.eudistack.net\"")
                .contains(">https://cgcom.eudistack.net<");
    }

    @Test
    void sendAccountCreatedNotice_accountThatAlreadyExisted_saysAPasskeyWasAdded() throws Exception {
        // EC-01, P17 (provisional texts)
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var notice = new AccountCreatedNotice(AT, "https://cgcom.eudistack.net/not-me#tok",
                Instant.parse("2026-11-06T09:42:00Z"), false, "iPhone · Safari", "https://cgcom.eudistack.net", 0);

        MimeMessage message = capture(sender.sendAccountCreatedNotice("ana@cgcom.es", notice, Locale.ENGLISH),
                "cgcom");

        assertThat(message.getSubject()).isEqualTo("You have a new passkey");
        assertThat(htmlOf(message))
                .contains("On 30/10/2026 at 10:42 a passkey was added to your wallet, on")
                .doesNotContain("You created your digital wallet");
    }

    @Test
    void sendAccountCreatedNotice_addedPasskeyWithoutDevice_saysTheLockAndHowToSayItWasNotYou() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var notice = new AccountCreatedNotice(AT, "https://cgcom.eudistack.net/not-me#tok",
                Instant.parse("2026-11-06T09:42:00Z"), false, null, "https://cgcom.eudistack.net", 7);

        MimeMessage message = capture(sender.sendAccountCreatedNotice("ana@cgcom.es", notice, ES), "cgcom");

        assertThat(message.getSubject()).isEqualTo("Tienes una llave de acceso nueva");
        assertThat(htmlOf(message))
                .contains("El 30/10/2026 a las 10:42 se añadió una llave de acceso a tu cartera.")
                .doesNotContain("en «")
                .contains("Durante 7 días, esta llave no puede quitar otras llaves, dispositivos ni correos.")
                .contains("Si no has sido tú, usa el enlace.")
                .contains("href=\"https://cgcom.eudistack.net/not-me#tok\"");
    }

    @Test
    void sendAccountCreatedNotice_addedPasskeyInCatalan_saysTheLock() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var notice = new AccountCreatedNotice(AT, "https://cgcom.eudistack.net/not-me#tok",
                Instant.parse("2026-11-06T09:42:00Z"), false, null, "https://cgcom.eudistack.net", 7);

        MimeMessage message = capture(sender.sendAccountCreatedNotice("ana@cgcom.es", notice, Locale.of("ca")),
                "cgcom");

        assertThat(message.getSubject()).isEqualTo("Tens una clau d'accés nova");
        assertThat(htmlOf(message)).contains("Durant 7 dies, aquesta clau no pot treure altres claus, dispositius ni correus.")
                .contains("Si no has estat tu, fes servir l&#39;enllaç.");
    }

    @Test
    void sendAccountCreatedNotice_addedPasskeyInEnglish_saysTheLock() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var notice = new AccountCreatedNotice(AT, "https://cgcom.eudistack.net/not-me#tok",
                Instant.parse("2026-11-06T09:42:00Z"), false, null, "https://cgcom.eudistack.net", 7);

        MimeMessage message = capture(sender.sendAccountCreatedNotice("ana@cgcom.es", notice, Locale.ENGLISH),
                "cgcom");

        assertThat(message.getSubject()).isEqualTo("You have a new passkey");
        assertThat(htmlOf(message)).contains("For 7 days, this passkey cannot remove other passkeys, devices or emails.")
                .contains("If it was not you, use the link.");
    }

    @Test
    void sendAccountCreatedNotice_newAccount_saysNothingOfLockNorOfAnAddedPasskey() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var notice = new AccountCreatedNotice(AT, "https://cgcom.eudistack.net/not-me#tok",
                Instant.parse("2026-11-06T09:42:00Z"), true, "iPhone · Safari", "https://cgcom.eudistack.net", 0);

        MimeMessage message = capture(sender.sendAccountCreatedNotice("ana@cgcom.es", notice, ES), "cgcom");

        assertThat(htmlOf(message)).doesNotContain("Durante").doesNotContain("Si no has sido tú, usa el enlace.");
    }

    // --- Alerta al contacto de seguridad ---

    @Test
    void sendOnboardingAlert_securityContact_getsTheMaskedEmailAndTheDateWithoutTheSystem() throws Exception {
        // FR-32: the alert never carries the holder's full email
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var alert = new OnboardingAlert(OnboardingAlert.mask("ana.garcia@cgcom.es"), AT, true);

        MimeMessage message = capture(sender.sendOnboardingAlert("security@cgcom.es", alert, ES), "cgcom");

        assertThat(message.getSubject()).isEqualTo("Alta de cartera no reconocida");
        assertThat(message.getAllRecipients()).extracting(Address::toString).containsExactly("security@cgcom.es");
        assertThat(htmlOf(message))
                .contains("El titular de a***@cgcom.es ha indicado que no creó su cartera.")
                .contains("Alta: 30/10/2026 10:42")
                .contains("el acceso a los dispositivos de esa alta")
                .doesNotContain("ana.garcia");
    }

    @Test
    void sendOnboardingAlert_accountThatAlreadyExisted_saysAPasskeyWasAdded() throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var alert = new OnboardingAlert(OnboardingAlert.mask("ana.garcia@cgcom.es"), AT, false);

        MimeMessage message = capture(sender.sendOnboardingAlert("security@cgcom.es", alert, Locale.ENGLISH),
                "cgcom");

        assertThat(message.getSubject()).isEqualTo("Wallet passkey not recognized");
        assertThat(htmlOf(message))
                .contains("The holder of a***@cgcom.es has said they did not add the new passkey to their wallet.")
                .contains("Added: 30/10/2026 10:42")
                .doesNotContain("ana.garcia");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "EMAIL|es|Correo de cartera no reconocido|El titular de a***@cgcom.es ha indicado que no añadió un correo a su cartera.|Se ha quitado ese correo de la cuenta",
            "EMAIL|ca|Correu de cartera no reconegut|El titular de a***@cgcom.es ha indicat que no va afegir un correu a la seva cartera.|S&#39;ha tret aquest correu del compte",
            "EMAIL|en|Wallet email not recognized|The holder of a***@cgcom.es has said they did not add an email to their wallet.|That email was removed from the account",
            "DEVICE|es|Dispositivo de cartera no reconocido|El titular de a***@cgcom.es ha indicado que no registró un dispositivo en su cartera.|Se ha desvinculado ese dispositivo y se han cerrado sus sesiones",
            "DEVICE|ca|Dispositiu de cartera no reconegut|El titular de a***@cgcom.es ha indicat que no va registrar un dispositiu a la seva cartera.|S&#39;ha desvinculat aquest dispositiu i s&#39;han tancat les seves sessions",
            "DEVICE|en|Wallet device not recognized|The holder of a***@cgcom.es has said they did not register a device in their wallet.|That device was unlinked and its sessions ended"})
    void sendOnboardingAlert_emailOrDeviceKind_hasItsOwnTextInEveryLanguage(String kind, String language,
            String subject, String body, String action) throws Exception {
        when(tenantRegistryRepository.findDisplayName("cgcom")).thenReturn(Mono.just("CGCOM"));
        var alert = new OnboardingAlert(OnboardingAlert.mask("ana.garcia@cgcom.es"), AT, false,
                com.eudistack.ebw.domain.model.OnboardingDisavowal.Kind.valueOf(kind));

        MimeMessage message = capture(sender.sendOnboardingAlert("security@cgcom.es", alert, Locale.of(language)),
                "cgcom");

        assertThat(message.getSubject()).isEqualTo(subject);
        assertThat(htmlOf(message)).doesNotContain("??").doesNotContain("ana.garcia")
                .contains(body).contains(action)
                .doesNotContain("llave de acceso").doesNotContain("passkey").doesNotContain("clau d&#39;accés");
    }

    // --- External system access trace ---

    @Test
    void sendOtp_smtpRejectsTheMessage_propagatesTheError() {
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));
        doThrow(new MailSendException("relay denied")).when(mailSender).send(any(MimeMessage.class));

        StepVerifier.create(sender.sendOtp(TO, "123456", ES)
                        .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, "dome")))
                .expectError(MailSendException.class)
                .verify();
    }

    @Test
    void sendOtp_smtpAccepts_stagesASuccessfulExternalSystemAccessWithoutTheRecipientOrTheCode() {
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));

        send("dome", ES);

        AuditEntry entry = auditTrail.staged().getFirst();
        assertThat(entry.result()).isEqualTo(AuditResult.SUCCESS);
        assertThat(entry.details()).containsEntry("system_type", "MailProvider")
                .containsEntry("operation", "verification-code-email");
        assertThat(entry.toString()).doesNotContain(TO).doesNotContain("123456");
    }

    @Test
    void sendOtp_smtpRejectsTheMessage_stagesAFailedExternalSystemAccess() {
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));
        doThrow(new MailSendException("relay denied")).when(mailSender).send(any(MimeMessage.class));

        StepVerifier.create(sender.sendOtp(TO, "123456", ES)
                        .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, "dome")))
                .expectError(MailSendException.class)
                .verify();

        AuditEntry entry = auditTrail.staged().getFirst();
        assertThat(entry.result()).isEqualTo(AuditResult.FAILURE);
        assertThat(entry.reason()).isEqualTo("ErrorResponse");
    }

    @Test
    void sendNewDeviceNotice_smtpAccepts_stagesTheAccessAsTheNewDeviceEmailWithoutTheRecipient() {
        when(tenantRegistryRepository.findDisplayName("dome")).thenReturn(Mono.just("DOME"));

        StepVerifier.create(sender.sendNewDeviceNotice(TO, new NewDeviceNotice(AT, "Mac · Chrome", false, DEVICES), ES)
                        .contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, "dome")))
                .verifyComplete();

        AuditEntry entry = auditTrail.staged().getFirst();
        assertThat(entry.result()).isEqualTo(AuditResult.SUCCESS);
        assertThat(entry.details()).containsEntry("operation", "new-device-email");
        assertThat(entry.toString()).doesNotContain(TO);
    }

    private MimeMessage send(String tenant, Locale locale) {
        return capture(sender.sendOtp(TO, "123456", locale), tenant);
    }

    private MimeMessage capture(Mono<Void> sending, String tenant) {
        StepVerifier.create(sending.contextWrite(ctx -> ctx.put(ReactorContextKeys.TENANT_DOMAIN, tenant)))
                .verifyComplete();
        ArgumentCaptor<MimeMessage> captor = ArgumentCaptor.forClass(MimeMessage.class);
        verify(mailSender).send(captor.capture());
        return captor.getValue();
    }

    /** HTML body: the first part of the multipart/related tree. */
    private static String htmlOf(MimeMessage message) throws Exception {
        message.saveChanges();
        Object content = message.getContent();
        while (content instanceof MimeMultipart multipart) {
            content = multipart.getBodyPart(0).getContent();
        }
        return (String) content;
    }

    private static List<String> contentIds(MimeMessage message) throws Exception {
        List<String> ids = new ArrayList<>();
        collectContentIds((MimeMultipart) message.getContent(), ids);
        return ids;
    }

    private static void collectContentIds(MimeMultipart multipart, List<String> ids) throws Exception {
        for (int i = 0; i < multipart.getCount(); i++) {
            var part = (MimeBodyPart) multipart.getBodyPart(i);
            if (part.getContent() instanceof MimeMultipart nested) {
                collectContentIds(nested, ids);
            } else if (part.getContentID() != null) {
                ids.add(part.getContentID());
            }
        }
    }
}
