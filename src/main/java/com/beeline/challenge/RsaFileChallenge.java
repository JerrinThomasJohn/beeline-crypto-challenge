package com.beeline.challenge;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.HexFormat;
import java.util.Set;

/** RSA-2048 key generation, SHA-256 hashing, and hybrid file encryption. */
public final class RsaFileChallenge {
    private static final int RSA_BITS = 2048;
    private static final int AES_KEY_BYTES = 32; // AES-256
    private static final int GCM_NONCE_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final byte[] MAGIC = "BRSA".getBytes(StandardCharsets.US_ASCII);
    private static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private RsaFileChallenge() { }

    public static void main(String[] args) {
        if (args.length != 2) {
            System.err.println("Usage: RsaFileChallenge <image-file> <output-directory>");
            System.exit(2);
        }

        try {
            run(Path.of(args[0]).toAbsolutePath().normalize(),
                    Path.of(args[1]).toAbsolutePath().normalize());
        } catch (Exception e) {
            System.err.println("Challenge failed: " + e.getMessage());
            e.printStackTrace(System.err);
            System.exit(1);
        }
    }

    private static void run(Path input, Path outputDir) throws Exception {
        if (!Files.isRegularFile(input)) {
            throw new IllegalArgumentException("Input file does not exist: " + input);
        }
        Files.createDirectories(outputDir);
        byte[] original = Files.readAllBytes(input);

        KeyPair keyPair = generateRsaKeyPair();
        Path publicKeyPath = outputDir.resolve("public_key.pem");
        Path privateKeyPath = outputDir.resolve("private_key.pem");
        writePem(publicKeyPath, "PUBLIC KEY", keyPair.getPublic().getEncoded());
        writePem(privateKeyPath, "PRIVATE KEY", keyPair.getPrivate().getEncoded());
        restrictPrivateKeyPermissions(privateKeyPath);

        Path originalPath = outputDir.resolve(input.getFileName());
        Path encryptedPath = outputDir.resolve(input.getFileName() + ".rsa.enc");
        Path decryptedPath = outputDir.resolve(decryptedFileName(input.getFileName().toString()));
        if (!input.equals(originalPath)) {
            Files.copy(input, originalPath, StandardCopyOption.REPLACE_EXISTING);
        }

        String originalHash = sha256Hex(original);
        Files.write(encryptedPath, encrypt(original, keyPair));
        byte[] decrypted = decrypt(Files.readAllBytes(encryptedPath), keyPair);
        Files.write(decryptedPath, decrypted);

        String decryptedHash = sha256Hex(decrypted);
        boolean identical = MessageDigest.isEqual(original, decrypted)
                && originalHash.equals(decryptedHash);
        if (!identical) {
            throw new IllegalStateException("Decrypted bytes do not match the original file.");
        }

        System.out.println("RSA key size: " + RSA_BITS + " bits");
        System.out.println("Original file: " + originalPath);
        System.out.println("Original size: " + original.length + " bytes");
        System.out.println("SHA-256: " + originalHash);
        System.out.println("Encrypted file: " + encryptedPath);
        System.out.println("Decrypted file: " + decryptedPath);
        System.out.println("Decrypted SHA-256: " + decryptedHash);
        System.out.println("Verification: PASS (original and decrypted bytes match)");
        System.out.println("Public key: " + publicKeyPath);
        System.out.println("Private key: " + privateKeyPath);
    }

    private static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_BITS, new SecureRandom());
        return generator.generateKeyPair();
    }

    private static byte[] encrypt(byte[] plaintext, KeyPair keyPair) throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] aesKey = new byte[AES_KEY_BYTES];
        byte[] nonce = new byte[GCM_NONCE_BYTES];
        random.nextBytes(aesKey);
        random.nextBytes(nonce);

        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsa.init(Cipher.ENCRYPT_MODE, keyPair.getPublic(), OAEP_SHA256, random);
        byte[] wrappedAesKey = rsa.doFinal(aesKey);

        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce), random);
        byte[] ciphertext = aes.doFinal(plaintext);

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            out.write(MAGIC);
            out.writeShort(wrappedAesKey.length);
            out.write(wrappedAesKey);
            out.writeByte(nonce.length);
            out.write(nonce);
            out.write(ciphertext);
        }
        return buffer.toByteArray();
    }

    private static byte[] decrypt(byte[] envelope, KeyPair keyPair) throws Exception {
        byte[] wrappedAesKey;
        byte[] nonce;
        byte[] ciphertext;

        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(envelope))) {
            byte[] magic = in.readNBytes(MAGIC.length);
            if (!MessageDigest.isEqual(MAGIC, magic)) {
                throw new IllegalArgumentException("Invalid encrypted file header.");
            }
            int wrappedKeyLength = in.readUnsignedShort();
            if (wrappedKeyLength != RSA_BITS / 8) {
                throw new IllegalArgumentException("Invalid RSA key length in encrypted file.");
            }
            wrappedAesKey = in.readNBytes(wrappedKeyLength);
            int nonceLength = in.readUnsignedByte();
            if (wrappedAesKey.length != wrappedKeyLength || nonceLength != GCM_NONCE_BYTES) {
                throw new IllegalArgumentException("Encrypted file is truncated or malformed.");
            }
            nonce = in.readNBytes(nonceLength);
            if (nonce.length != nonceLength) {
                throw new IllegalArgumentException("Encrypted file is missing its nonce.");
            }
            ciphertext = in.readAllBytes();
        }

        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsa.init(Cipher.DECRYPT_MODE, keyPair.getPrivate(), OAEP_SHA256);
        byte[] aesKey = rsa.doFinal(wrappedAesKey);

        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce));
        return aes.doFinal(ciphertext); // Fails if the encrypted contents were altered.
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static void writePem(Path path, String label, byte[] derBytes) throws Exception {
        String base64 = java.util.Base64.getMimeEncoder(64, new byte[]{'\n'})
                .encodeToString(derBytes);
        String pem = "-----BEGIN " + label + "-----\n" + base64
                + "\n-----END " + label + "-----\n";
        Files.writeString(path, pem, StandardCharsets.US_ASCII);
    }

    private static String decryptedFileName(String originalName) {
        int dot = originalName.lastIndexOf('.');
        return dot > 0
                ? originalName.substring(0, dot) + ".decrypted" + originalName.substring(dot)
                : originalName + ".decrypted";
    }

    private static void restrictPrivateKeyPermissions(Path privateKeyPath) {
        try {
            Files.setPosixFilePermissions(privateKeyPath, Set.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | java.io.IOException ignored) {
            // POSIX permissions are not supported on every operating system.
        }
    }
}
