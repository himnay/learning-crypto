package com.org.learning.crypto.symmetric.aes.ecb;

import com.org.learning.crypto.common.Bytes;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The "ECB penguin" in text form. Turn a picture into bytes (one 16-byte block per pixel), encrypt it, then draw
 * the ciphertext one character per block. With ECB every equal pixel becomes the same ciphertext block, so the
 * picture survives encryption. With CBC, CTR or GCM the same picture comes out as noise.
 */
public final class EcbPatternLeak {

    /** Used when the ciphertext has only a few distinct blocks: the picture is still there. */
    private static final String PALETTE = " #*+o";
    /** Used when nearly every block is different: noise. */
    private static final String NOISE = ".:-=+*#%@";

    private EcbPatternLeak() {
    }

    /** One 16-byte block per character, every byte set to that character, row after row. */
    public static byte[] picture(List<String> rows) {
        int width = rows.getFirst().length();
        byte[] pixels = new byte[rows.size() * width * 16];
        int offset = 0;
        for (String row : rows) {
            if (row.length() != width) {
                throw new IllegalArgumentException("all rows must have the same width");
            }
            for (char pixel : row.toCharArray()) {
                Arrays.fill(pixels, offset, offset + 16, (byte) pixel);
                offset += 16;
            }
        }
        return pixels;
    }

    /** Draws the first {@code width × height} 16-byte blocks of {@code data}, one character per block. */
    public static List<String> render(byte[] data, int width, int height) {
        List<String> blocks = new ArrayList<>();
        for (int i = 0; i < width * height; i++) {
            blocks.add(Bytes.hex(Arrays.copyOfRange(data, 16 * i, 16 * i + 16)));
        }
        Map<String, Integer> firstSeen = new LinkedHashMap<>();
        blocks.forEach(block -> firstSeen.putIfAbsent(block, firstSeen.size()));
        boolean fewDistinct = firstSeen.size() <= PALETTE.length();

        List<String> rows = new ArrayList<>();
        for (int y = 0; y < height; y++) {
            StringBuilder row = new StringBuilder();
            for (int x = 0; x < width; x++) {
                String block = blocks.get(y * width + x);
                row.append(fewDistinct
                        ? PALETTE.charAt(firstSeen.get(block))
                        : NOISE.charAt(Math.floorMod(block.hashCode(), NOISE.length())));
            }
            rows.add(row.toString());
        }
        return rows;
    }

    /** How many different 16-byte blocks {@code data} contains. */
    public static int distinctBlocks(byte[] data) {
        return (int) java.util.stream.IntStream.range(0, data.length / 16)
                .mapToObj(i -> Bytes.hex(Arrays.copyOfRange(data, 16 * i, 16 * i + 16)))
                .distinct()
                .count();
    }
}
