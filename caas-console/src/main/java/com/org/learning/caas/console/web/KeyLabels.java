package com.org.learning.caas.console.web;

import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

import org.springframework.stereotype.Component;

import com.org.learning.caas.console.client.model.KeyView;

/** How the key pages word a key's usage and status: templates call it as {@code @labels}. */
@Component("labels")
public class KeyLabels {

    /** {@code [WRAP_KEY, UNWRAP_KEY]} reads {@code Wrap key, Unwrap key}, the server's own label. */
    public String usage(List<String> operations) {
        return operations.stream().map(KeyLabels::sentenceCase).collect(Collectors.joining(", "));
    }

    /** {@code Active}, {@code Expired}, {@code Disabled}, or for a rotated key {@code Grace → <new alias>}. */
    public String status(KeyView key) {
        if ("GRACE".equals(key.status()) && key.rotatedTo() != null) {
            return "Grace → " + key.rotatedTo();
        }
        return sentenceCase(key.status());
    }

    /** What a key in Grace still does with existing data: {@code decrypts}, {@code verifies} or {@code unwraps}. */
    public String graceUse(KeyView key) {
        if (key.usage().contains("VERIFY")) {
            return "verifies";
        }
        return key.usage().contains("UNWRAP_KEY") ? "unwraps" : "decrypts";
    }

    /** What to do with the data before a key in Grace expires, so that it stays readable. */
    public String remedy(KeyView key) {
        if (key.usage().contains("VERIFY")) {
            return "Re-sign data";
        }
        return key.usage().contains("UNWRAP_KEY") ? "Rewrap data keys" : "Re-encrypt data";
    }

    private static String sentenceCase(String code) {
        String words = code.replace('_', ' ').toLowerCase(Locale.ROOT);
        return words.isEmpty() ? words : Character.toUpperCase(words.charAt(0)) + words.substring(1);
    }
}
