package com.smtpproxy.scan.ai;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class BecPreChecksTest {

    private static final CustomerPolicy.BecContext BEC = new CustomerPolicy.BecContext(
            List.of(new CustomerPolicy.BecVip("Dana Ruiz", "CEO", List.of("dana.ruiz@acme.test"))),
            List.of("acme-supplies.com", "payroll-co.com"),
            List.of("ap@acme.test"));
    private static final CustomerPolicy.DomainsConfig DOMAINS =
            new CustomerPolicy.DomainsConfig(List.of("acme.test"), List.of("acme.test"));

    private static Map<String, Object> inbound(String message) throws Exception {
        MessageView view = MessageView.parse(new ByteArrayInputStream(message.getBytes(StandardCharsets.UTF_8)));
        return BecPreChecks.compute(view, MailDirection.INBOUND, BEC, DOMAINS);
    }

    @Test
    void vipDisplayNameFromFreeMailIsASpoof() throws Exception {
        Map<String, Object> f = inbound("""
                From: "Dana Ruiz" <dana.ruiz.ceo@gmail.com>
                Subject: quick favour

                Are you at your desk? I need you to buy some gift cards for a client today.
                """);
        assertThat(f.get("vipDisplayNameSpoof")).isEqualTo(Map.of("vip", "Dana Ruiz", "title", "CEO", "external", true));
        assertThat(f).containsEntry("externalSender", true).containsEntry("fromFreeMail", true);
        assertThat(f.get("paymentKeywords")).isEqualTo(List.of("GIFT_CARD"));
    }

    @Test
    void withoutDomainsExternalIsLeftOutNotFalse() throws Exception {
        MessageView view = MessageView.parse(new ByteArrayInputStream(
                "From: Dana Ruiz <dana.ruiz.ceo@gmail.com>\n\nhi\n".getBytes(StandardCharsets.UTF_8)));
        Map<String, Object> f = BecPreChecks.compute(view, MailDirection.INBOUND, BEC, null);
        assertThat(f).doesNotContainKey("externalSender");
        assertThat(f.get("vipDisplayNameSpoof")).isEqualTo(Map.of("vip", "Dana Ruiz", "title", "CEO"));
    }

    @Test
    void theRealVipIsNotASpoofAndNamesFoldAccentsAndOrder() throws Exception {
        assertThat(inbound("From: Dana Ruiz <Dana.Ruiz@acme.test>\n\nhi\n")).doesNotContainKey("vipDisplayNameSpoof");
        assertThat(inbound("From: \"Ruiz, Dána\" <x@other.test>\n\nhi\n")).containsKey("vipDisplayNameSpoof");
        assertThat(inbound("From: \"Dana Ruiz (CEO)\" <x@other.test>\n\nhi\n")).containsKey("vipDisplayNameSpoof");
        assertThat(inbound("From: =?UTF-8?Q?Dana_Ruiz?= <x@other.test>\n\nhi\n")).containsKey("vipDisplayNameSpoof");
        assertThat(inbound("From: Danae Ruizz <x@other.test>\n\nhi\n")).doesNotContainKey("vipDisplayNameSpoof");
        assertThat(BecPreChecks.namesMatch("dana", "dana")).isTrue();
        assertThat(BecPreChecks.namesMatch("dana smith", "dana")).isFalse();
    }

    @Test
    void lookalikeVendorDomainsAreFlaggedButTheRealOneIsNot() throws Exception {
        assertThat(inbound("From: Acme Billing <billing@acme-suppl1es.com>\n\ninvoice\n").get("lookalikeDomain"))
                .isEqualTo(Map.of("domain", "acme-suppl1es.com", "resembles", "acme-supplies.com", "how", "confusable"));
        assertThat(inbound("From: b@acmesupplies.com\n\ninvoice\n").get("lookalikeDomain"))
                .isEqualTo(Map.of("domain", "acmesupplies.com", "resembles", "acme-supplies.com", "how", "edit-distance-1"));
        assertThat(inbound("From: b@payroll-co.com.billing-portal.net\n\nx\n").get("lookalikeDomain"))
                .isEqualTo(Map.of("domain", "payroll-co.com.billing-portal.net", "resembles", "payroll-co.com", "how", "prefix"));
        assertThat(inbound("From: b@acrne.test\n\nx\n")).containsKey("lookalikeDomain");      // rn -> m of acme.test
        assertThat(inbound("From: b@acme-supplies.com\n\ninvoice\n")).doesNotContainKey("lookalikeDomain");
        assertThat(inbound("From: b@billing.acme-supplies.com\n\ninvoice\n")).doesNotContainKey("lookalikeDomain");
        assertThat(inbound("From: b@unrelated.org\n\nx\n")).doesNotContainKey("lookalikeDomain");
    }

    @Test
    void lookalikeInReplyToCountsToo() throws Exception {
        Map<String, Object> f = inbound("""
                From: Acme Supplies <ar@acme-supplies.com>
                Reply-To: ar@acme-suppiies.com

                Please note our new bank details for this invoice.
                """);
        assertThat(f).containsKey("lookalikeDomain").containsEntry("replyToDiffers", true)
                .doesNotContainKey("replyToFreeMail");
        assertThat(f.get("paymentKeywords")).isEqualTo(List.of("BANK_DETAILS_CHANGE"));
    }

    @Test
    void replyToOnFreeMail() throws Exception {
        Map<String, Object> f = inbound("From: Vendor <ar@vendor.test>\nReply-To: <vendor.ar@outlook.com>\n\nhi\n");
        assertThat(f).containsEntry("replyToDiffers", true).containsEntry("replyToFreeMail", true);
    }

    @Test
    void paymentKeywordClasses() {
        assertThat(BecPreChecks.paymentKeywords("Please wire the funds today, IBAN GB82WEST12345698765432"))
                .containsExactly("IBAN", "WIRE_TRANSFER");
        assertThat(BecPreChecks.paymentKeywords("new routing number and account no. below"))
                .containsExactly("ACCOUNT_OR_ROUTING_NUMBER");
        assertThat(BecPreChecks.paymentKeywords("Can you send me all W-2s for 2026?"))
                .containsExactly("PAYROLL_OR_TAX_FORMS");
        assertThat(BecPreChecks.paymentKeywords("I need to update my direct deposit"))
                .containsExactly("BANK_DETAILS_CHANGE", "PAYROLL_OR_TAX_FORMS");
        assertThat(BecPreChecks.paymentKeywords("Lunch at noon? Bring the slides.")).isEmpty();
        assertThat(BecPreChecks.paymentKeywords("Verify your account now or lose access")).isEmpty();
    }

    @Test
    void base64HtmlBodyIsDecodedAndAttachmentsIgnored() throws Exception {
        String html = java.util.Base64.getMimeEncoder().encodeToString(
                "<p>Kindly purchase <b>Apple gift cards</b> now</p>".getBytes(StandardCharsets.UTF_8));
        String attachment = java.util.Base64.getMimeEncoder().encodeToString(
                "wire transfer IBAN".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> f = inbound("""
                From: x@other.test
                Content-Type: multipart/mixed; boundary=b1

                --b1
                Content-Type: text/html; charset=UTF-8
                Content-Transfer-Encoding: base64

                %s
                --b1
                Content-Type: text/plain
                Content-Disposition: attachment; filename=notes.txt
                Content-Transfer-Encoding: base64

                %s
                --b1--
                """.formatted(html, attachment));
        assertThat(f.get("paymentKeywords")).isEqualTo(List.of("GIFT_CARD"));
    }

    @Test
    void outboundComputesFinanceContactButNoSpoofChecks() throws Exception {
        MessageView view = MessageView.parse(new ByteArrayInputStream(
                "From: Dana Ruiz <sales@acme.test>\nSubject: Updated bank details\n\nPlease wire to our new account.\n"
                        .getBytes(StandardCharsets.UTF_8)));
        Map<String, Object> f = BecPreChecks.compute(view, MailDirection.OUTBOUND, BEC, DOMAINS);
        assertThat(f).containsEntry("senderIsFinanceContact", false)
                .doesNotContainKey("vipDisplayNameSpoof").doesNotContainKey("externalSender");
        assertThat(f.get("paymentKeywords")).isEqualTo(List.of("BANK_DETAILS_CHANGE", "WIRE_TRANSFER"));
    }

    @Test
    void reducedMessageKeepsHeadersAndTextOnly() throws Exception {
        MessageView view = MessageView.parse(new ByteArrayInputStream("""
                From: =?UTF-8?Q?Dana_Ru=C3=ADz?= <d@x.test>
                To: a@acme.test
                X-Other: dropped
                Subject: hello
                Content-Type: multipart/mixed; boundary=b1

                --b1
                Content-Type: text/plain; charset=ISO-8859-1
                Content-Transfer-Encoding: quoted-printable

                Caf=E9 at 3
                --b1
                Content-Type: application/pdf
                Content-Disposition: attachment; filename=invoice.pdf

                JVBERi0xLjQK
                --b1--
                """.getBytes(StandardCharsets.UTF_8)));
        String reduced = new String(view.reducedMessage(), StandardCharsets.UTF_8);
        assertThat(reduced).startsWith("From: =?UTF-8?Q?Dana_Ru=C3=ADz?= <d@x.test>\r\nTo: a@acme.test\r\nSubject: hello\r\n")
                .contains("Content-Type: text/plain; charset=UTF-8\r\n")
                .endsWith("\r\n\r\nCafé at 3")
                .doesNotContain("X-Other").doesNotContain("JVBERi0").doesNotContain("invoice.pdf");
        assertThat(view.from().getName()).isEqualTo("Dana Ruíz");
    }
}
