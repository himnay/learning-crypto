package com.org.learning.crypto.hash.password;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Why passwords need a salt and a slow hash, shown from the attacker's side after a database leak.
 *
 * <ul>
 *   <li><b>Unsalted fast hash</b> ({@link #precompute} + {@link #lookup}): hash a wordlist once, then crack every
 *       user with a map lookup. Equal passwords have equal hashes, so one entry cracks them all. A rainbow table
 *       is the same idea, compressed to trade lookup time for disk space.</li>
 *   <li><b>Salted slow hash</b> ({@link #guess}): nothing can be precomputed, because each user's salt is
 *       different, so every guess must be hashed again for every user, at the hasher's full cost. A weak
 *       password still falls to a short wordlist; the salt and cost only make that slow and per-user.</li>
 * </ul>
 */
public final class DictionaryAttack {

    private DictionaryAttack() {
    }

    /** Hex hash → password, for every word in the list. */
    public static Map<String, String> precompute(List<String> wordlist, HashFunction hash) {
        Map<String, String> table = new HashMap<>();
        for (String word : wordlist) {
            table.put(hash.hex(Bytes.utf8(word)), word);
        }
        return table;
    }

    /** Cracks an unsalted hash with one map lookup. */
    public static Optional<String> lookup(Map<String, String> table, String leakedHashHex) {
        return Optional.ofNullable(table.get(leakedHashHex));
    }

    /** The result of guessing against one salted hash. */
    public record Result(Optional<String> password, int guesses) {
    }

    /** Tries each word against one stored salted hash; each try costs a full {@link PasswordHasher#verify}. */
    public static Result guess(PasswordHasher hasher, String storedHash, List<String> wordlist) {
        int guesses = 0;
        for (String word : wordlist) {
            guesses++;
            if (hasher.verify(word.toCharArray(), storedHash)) {
                return new Result(Optional.of(word), guesses);
            }
        }
        return new Result(Optional.empty(), guesses);
    }
}
