package org.shelfwise.library.service;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;

@Service
public class CoverService {

    private static final String CATALOG_URL = "https://catalog.example.org/api/covers";
    private static final byte[] EXPORT_KEY = "library-export-k".getBytes();

    private final HttpClient http = HttpClient.newHttpClient();

    public byte[] download(String url) throws IOException {
        try (InputStream in = new URL(url).openStream()) {
            return in.readAllBytes();
        }
    }

    public String catalogEntry(String isbn) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(CATALOG_URL + "?isbn=" + java.net.URLEncoder.encode(isbn, "UTF-8"))).build();
        return http.send(request, HttpResponse.BodyHandlers.ofString()).body();
    }

    public Document parseOnix(byte[] xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new ByteArrayInputStream(xml));
    }

    public Document parseOnixSafely(byte[] xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        return factory.newDocumentBuilder().parse(new ByteArrayInputStream(xml));
    }

    public Object restoreSession(String cookie) throws IOException, ClassNotFoundException {
        byte[] raw = Base64.getDecoder().decode(cookie);
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(raw))) {
            return in.readObject();
        }
    }

    public String fingerprint(byte[] data) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return Base64.getEncoder().encodeToString(digest.digest(data));
    }

    public String legacyPasswordHash(String password) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        return Base64.getEncoder().encodeToString(digest.digest(password.getBytes()));
    }

    public byte[] encryptExport(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(EXPORT_KEY, "AES"));
        return cipher.doFinal(data);
    }

    public byte[] encryptExportGcm(byte[] data, javax.crypto.SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
        return cipher.doFinal(data);
    }

    public String loanCode() {
        Random random = new Random();
        return String.format("%06d", random.nextInt(1_000_000));
    }

    public int shelfForDisplay(int shelves) {
        return new Random().nextInt(shelves);
    }
}
