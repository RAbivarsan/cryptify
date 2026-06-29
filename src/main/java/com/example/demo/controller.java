package com.example.demo;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.spec.KeySpec;
import java.util.Base64;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;

@Controller
public class controller {
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int TAG_LENGTH_BIT = 128;
    private static final int IV_LENGTH_BYTE = 12;
    private static final int ITERATION_COUNT = 65536;
    private static final int KEY_LENGTH = 256;

    // --- KEY GENERATION & IV FORMATTING ---
    public static SecretKey getKeyFromPassword(String password, String salt) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt.getBytes(), ITERATION_COUNT, KEY_LENGTH);
        return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
    }

    public static byte[] getValidIv(String userIv) {
        byte[] iv = new byte[IV_LENGTH_BYTE];
        byte[] inputBytes = userIv.getBytes();
        int length = Math.min(inputBytes.length, IV_LENGTH_BYTE);
        System.arraycopy(inputBytes, 0, iv, 0, length);
        return iv;
    }

    // --- STRING ENCRYPTION (Original) ---
    public static String encryptString(String message, SecretKey key, byte[] iv) throws Exception {
        byte[] cipherText = encryptBytes(message.getBytes(), key, iv);
        return Base64.getEncoder().encodeToString(cipherText);
    }

    public static String decryptString(String encryptedMessage, SecretKey key, byte[] iv) throws Exception {
        byte[] cipherText = Base64.getDecoder().decode(encryptedMessage);
        byte[] plainText = decryptBytes(cipherText, key, iv);
        return new String(plainText);
    }

    // --- BYTE ARRAY ENCRYPTION (For Images/Files) ---
    public static byte[] encryptBytes(byte[] data, SecretKey key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(TAG_LENGTH_BIT, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);
        return cipher.doFinal(data);
    }

    public static byte[] decryptBytes(byte[] cipherText, SecretKey key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(TAG_LENGTH_BIT, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, gcmSpec);
        return cipher.doFinal(cipherText);
    }

    // --- ENDPOINTS ---
    @GetMapping("/form")
    public String showForm() {
        return "index";
    }


    // Endpoint 1: Text Processing
    @PostMapping("/process")
    public String processText(
            @RequestParam("messageData") String messageData,
            @RequestParam("keyValue") String keyValue,
            @RequestParam("saltValue") String saltValue,
            @RequestParam("ivValue") String ivValue,
            @RequestParam("action") String action,
            Model model) {

        try {
            SecretKey secretKey = getKeyFromPassword(keyValue, saltValue);
            byte[] ivBytes = getValidIv(ivValue);

            if ("encrypt".equalsIgnoreCase(action)) {
                String encrypted = encryptString(messageData, secretKey, ivBytes);
                model.addAttribute("textResultLabel", "Encrypted Data (Base64)");
                model.addAttribute("textResultData", encrypted);
            } else if ("decrypt".equalsIgnoreCase(action)) {
                String decrypted = decryptString(messageData, secretKey, ivBytes);
                model.addAttribute("textResultLabel", "Decrypted Data (Plain Text)");
                model.addAttribute("textResultData", decrypted);
            }
            model.addAttribute("textAction", action.toUpperCase());

        } catch (Exception e) {
            e.printStackTrace();
            model.addAttribute("textError", "Text operation failed. Check your Key, Salt, and IV.");
        }
        return "index";
    }

    // Endpoint 2: Image Processing
    @PostMapping("/process-image")
    public String processImage(
            @RequestParam("imageFile") MultipartFile file,
            @RequestParam("keyValue") String keyValue,
            @RequestParam("saltValue") String saltValue,
            @RequestParam("ivValue") String ivValue,
            @RequestParam("action") String action,
            Model model) {

        try {
            SecretKey secretKey = getKeyFromPassword(keyValue, saltValue);
            byte[] ivBytes = getValidIv(ivValue);
            byte[] fileBytes = file.getBytes();

            if ("encrypt".equalsIgnoreCase(action)) {
                // Encrypt the image bytes and convert to Base64 so it can be downloaded as text
                byte[] encryptedBytes = encryptBytes(fileBytes, secretKey, ivBytes);
                String base64Encrypted = Base64.getEncoder().encodeToString(encryptedBytes);

                model.addAttribute("imageAction", "ENCRYPT");
                model.addAttribute("encryptedFileBase64", base64Encrypted);

            } else if ("decrypt".equalsIgnoreCase(action)) {
                // The uploaded file is assumed to be a text file containing the Base64 encrypted string
                String uploadedBase64 = new String(fileBytes).trim();
                byte[] cipherText = Base64.getDecoder().decode(uploadedBase64);

                // Decrypt back to original image bytes
                byte[] decryptedBytes = decryptBytes(cipherText, secretKey, ivBytes);
                String base64DecryptedImage = Base64.getEncoder().encodeToString(decryptedBytes);

                model.addAttribute("imageAction", "DECRYPT");
                // Pass it to frontend to render as an actual image
                model.addAttribute("decryptedImageBase64", "data:image/png;base64," + base64DecryptedImage);
            }
        } catch (Exception e) {
            e.printStackTrace();
            model.addAttribute("imageError", "Image operation failed. Ensure you are uploading the correct file and using the correct credentials.");
        }
        return "index";
    }

    @GetMapping("/doc")
        public String showDoc(){
        return "document";
    }

}