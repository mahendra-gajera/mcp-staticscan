package com.example.vulnerable;

import java.sql.*;
import java.io.*;
import javax.servlet.http.*;
import javax.xml.parsers.*;
import org.xml.sax.InputSource;

public class VulnerableApp {

    // CWE-89: SQL Injection
    public void getUserData(HttpServletRequest request) throws SQLException {
        String userId = request.getParameter("userId");
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/db", "user", "pass");
        Statement stmt = conn.createStatement();
        // VULNERABLE: Direct concatenation of user input
        String query = "SELECT * FROM users WHERE id = '" + userId + "'";
        ResultSet rs = stmt.executeQuery(query);
    }

    // CWE-79: Cross-Site Scripting (XSS)
    public void displayUserInput(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String userInput = request.getParameter("name");
        PrintWriter out = response.getWriter();
        // VULNERABLE: Reflecting user input without encoding
        out.println("<html><body>Hello " + userInput + "</body></html>");
    }

    // CWE-611: XXE (XML External Entity)
    public void parseXml(String xmlData) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // VULNERABLE: XXE not disabled
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.parse(new InputSource(new StringReader(xmlData)));
    }

    // CWE-78: Command Injection
    public void executeCommand(HttpServletRequest request) throws IOException {
        String fileName = request.getParameter("file");
        // VULNERABLE: Command injection
        Runtime.getRuntime().exec("cat " + fileName);
    }

    // CWE-259: Hardcoded Password
    private static final String DB_PASSWORD = "SuperSecret123!";
    private static final String API_KEY = "sk-1234567890abcdef";

    // CWE-327: Weak Cryptography
    public void weakEncryption(String data) throws Exception {
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("DES");
        // VULNERABLE: DES is weak encryption
    }

    // CWE-502: Deserialization of Untrusted Data
    public void deserializeData(HttpServletRequest request) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
        // VULNERABLE: Deserializing untrusted data
        Object obj = ois.readObject();
    }

    // CWE-22: Path Traversal
    public void readFile(HttpServletRequest request) throws IOException {
        String fileName = request.getParameter("filename");
        // VULNERABLE: Path traversal
        File file = new File("/var/data/" + fileName);
        FileInputStream fis = new FileInputStream(file);
    }

    // CWE-312: Cleartext Storage of Sensitive Information
    public void logSensitiveData(String creditCard) {
        System.out.println("Processing credit card: " + creditCard);
    }
}
