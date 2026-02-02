import org.objectweb.asm.*;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;
import java.util.zip.*;


public class DualAuthPatcher {

    private static final String FableDualAuth_DOMAIN = System.getenv("HYTALE_AUTH_DOMAIN") != null
        ? System.getenv("HYTALE_AUTH_DOMAIN") : "auth.nostep.xyz";

    private static final String OFFICIAL_SESSION_URL = "https://sessions.hytale.com";
    private static final String OFFICIAL_ISSUER = "https://sessions.hytale.com";

    
    
    private static final String FableDualAuth_SESSION_URL = "https://" + FableDualAuth_DOMAIN;
    private static final String FableDualAuth_ISSUER = FableDualAuth_SESSION_URL;

    private static final String FableDualAuth_BASE_DOMAIN = extractBaseDomain(FableDualAuth_DOMAIN);

    private static String extractBaseDomain(String domain) {
        int firstDot = domain.indexOf('.');
        if (firstDot > 0) {
            String afterFirstDot = domain.substring(firstDot + 1);
            
            if (afterFirstDot.indexOf('.') > 0) {
                return afterFirstDot;
            }
        }
        return domain;
    }

    
    private static final String AUTH_PKG = "com/hypixel/hytale/server/core/auth/";
    private static final String JWKS_FETCHER_CLASS = AUTH_PKG + "DualJwksFetcher";
    private static final String CONTEXT_CLASS = AUTH_PKG + "DualAuthContext";
    private static final String HELPER_CLASS = AUTH_PKG + "DualAuthHelper";
    private static final String SERVER_IDENTITY_CLASS = AUTH_PKG + "DualServerIdentity";
    private static final String TOKEN_MANAGER_CLASS = AUTH_PKG + "DualServerTokenManager";

    
    private static final String JWT_VALIDATOR_CLASS = "com/hypixel/hytale/server/core/auth/JWTValidator";
    private static final String SESSION_SERVICE_CLIENT_CLASS = "com/hypixel/hytale/server/core/auth/SessionServiceClient";
    private static final String AUTH_GRANT_CLASS = "com/hypixel/hytale/protocol/packets/auth/AuthGrant";
    private static final String SERVER_AUTH_MANAGER_CLASS = "com/hypixel/hytale/server/core/auth/ServerAuthManager";

    private static int patchCount = 0;
    private static boolean verbose = true;
    private static Set<String> patchedMethods = new HashSet<>();

    
    private static class SafeClassWriter extends ClassWriter {
        public SafeClassWriter(int flags) {
            super(flags);
        }

        public SafeClassWriter(ClassReader classReader, int flags) {
            super(classReader, flags);
        }

        @Override
        protected String getCommonSuperClass(String type1, String type2) {
            
            try {
                return super.getCommonSuperClass(type1, type2);
            } catch (RuntimeException e) {
                
                
                
                return "java/lang/Object";
            }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.out.println("Usage: java DualAuthPatcher <HytaleServer.jar> [output.jar]");
            System.exit(1);
        }

        String inputJar = args[0];
        String outputJar = args.length > 1 ? args[1] : inputJar;

        System.out.println("+---------------------------------------------------------------+");
        System.out.println("|     Hytale Server TRUE Dual Authentication Patcher v9.1       |");
        System.out.println("+---------------------------------------------------------------+");
        System.out.println();
        System.out.println("Input:  " + inputJar);
        System.out.println("Output: " + outputJar);
        System.out.println();
        System.out.println("Configuration:");
        System.out.println("  Official: " + OFFICIAL_SESSION_URL + " (issuer: " + OFFICIAL_ISSUER + ")");
        System.out.println("  FableDualAuth:      " + FableDualAuth_SESSION_URL + " (issuer: " + FableDualAuth_ISSUER + ")");
        System.out.println("  FableDualAuth Base: *." + FableDualAuth_BASE_DOMAIN + " (backward compatible issuers)");
        System.out.println();

        patchJar(inputJar, outputJar);
    }

    private static void patchJar(String inputJar, String outputJar) throws Exception {
        Path tempOutput = Files.createTempFile("hytale-patched-", ".jar");

        Map<String, byte[]> patchedClasses = new LinkedHashMap<>();
        List<String> foundClasses = new ArrayList<>();

        System.out.println("--- Phase 1: Scanning JAR for auth classes ---");
        System.out.println();

        try (ZipFile zipIn = new ZipFile(inputJar)) {
            Enumeration<? extends ZipEntry> entries = zipIn.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!name.endsWith(".class")) continue;

                byte[] classBytes = readAllBytes(zipIn.getInputStream(entry));

                
                String className = name.replace(".class", "");

                
                if (className.equals(JWT_VALIDATOR_CLASS)) {
                    System.out.println("Found JWTValidator - will patch JWKS fetching and issuer validation");
                    foundClasses.add(name);
                    byte[] patched = patchJWTValidator(classBytes);
                    if (patched != null) {
                        patchedClasses.put(name, patched);
                    }
                }
                
                else if (className.equals(SESSION_SERVICE_CLIENT_CLASS)) {
                    System.out.println("Found SessionServiceClient - will patch authorization routing");
                    foundClasses.add(name);
                    byte[] patched = patchSessionServiceClient(classBytes);
                    if (patched != null) {
                        patchedClasses.put(name, patched);
                    }
                }
                
                else if (className.contains("HandshakeHandler")) {
                    System.out.println("Found HandshakeHandler - will patch to use dual token manager");
                    foundClasses.add(name);
                    byte[] patched = patchHandshakeHandler(classBytes);
                    if (patched != null) {
                        patchedClasses.put(name, patched);
                    }
                }
                
                else if (className.equals(AUTH_GRANT_CLASS)) {
                    System.out.println("Found AuthGrant - will patch to suppress server identity for FableDualAuth");
                    foundClasses.add(name);
                    byte[] patched = patchAuthGrant(classBytes);
                    if (patched != null) {
                        patchedClasses.put(name, patched);
                    }
                }
                
                else if (className.equals(SERVER_AUTH_MANAGER_CLASS)) {
                    System.out.println("Found ServerAuthManager - will patch for dual token management");
                    foundClasses.add(name);
                    byte[] patched = patchServerAuthManager(classBytes);
                    if (patched != null) {
                        patchedClasses.put(name, patched);
                    }
                }
                
                
                else if ((containsString(classBytes, OFFICIAL_SESSION_URL) ||
                         containsString(classBytes, "sessions.hytale.com")) &&
                         !isOAuthClass(className)) {
                    foundClasses.add(name);
                    byte[] patched = patchGenericClass(name, classBytes);
                    if (patched != null) {
                        patchedClasses.put(name, patched);
                    }
                }
            }
        }

        System.out.println();
        System.out.println("--- Phase 2: Generating Dual Auth Classes ---");
        System.out.println();

        
        byte[] contextBytes = generateDualAuthContext();
        System.out.println("Generated: " + CONTEXT_CLASS + ".class (thread-local issuer tracking)");

        byte[] helperBytes = generateDualAuthHelper();
        System.out.println("Generated: " + HELPER_CLASS + ".class (issuer validation helpers)");

        byte[] fetcherBytes = generateDualJwksFetcher();
        System.out.println("Generated: " + JWKS_FETCHER_CLASS + ".class (dual JWKS fetching)");

        byte[] serverIdentityBytes = generateDualServerIdentity();
        System.out.println("Generated: " + SERVER_IDENTITY_CLASS + ".class (FableDualAuth server identity)");

        byte[] tokenManagerBytes = generateDualServerTokenManager();
        System.out.println("Generated: " + TOKEN_MANAGER_CLASS + ".class (dual token storage)");

        System.out.println();
        System.out.println("--- Phase 3: Writing Patched JAR ---");
        System.out.println();

        try (ZipFile zipIn = new ZipFile(inputJar);
             ZipOutputStream zipOut = new ZipOutputStream(new FileOutputStream(tempOutput.toFile()))) {

            
            addClassToJar(zipOut, CONTEXT_CLASS + ".class", contextBytes);
            addClassToJar(zipOut, HELPER_CLASS + ".class", helperBytes);
            addClassToJar(zipOut, JWKS_FETCHER_CLASS + ".class", fetcherBytes);
            addClassToJar(zipOut, SERVER_IDENTITY_CLASS + ".class", serverIdentityBytes);
            addClassToJar(zipOut, TOKEN_MANAGER_CLASS + ".class", tokenManagerBytes);

            
            Set<String> generatedClasses = new HashSet<>();
            generatedClasses.add(CONTEXT_CLASS + ".class");
            generatedClasses.add(HELPER_CLASS + ".class");
            generatedClasses.add(JWKS_FETCHER_CLASS + ".class");
            generatedClasses.add(SERVER_IDENTITY_CLASS + ".class");
            generatedClasses.add(TOKEN_MANAGER_CLASS + ".class");

            
            Enumeration<? extends ZipEntry> entries = zipIn.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();

                
                if (generatedClasses.contains(name)) {
                    System.out.println("[SKIP] Already added fresh version: " + name);
                    continue;
                }

                ZipEntry newEntry = new ZipEntry(name);
                zipOut.putNextEntry(newEntry);

                if (patchedClasses.containsKey(name)) {
                    zipOut.write(patchedClasses.get(name));
                    System.out.println("[OK] Patched: " + name);
                } else {
                    copy(zipIn.getInputStream(entry), zipOut);
                }

                zipOut.closeEntry();
            }
        }

        Files.move(tempOutput, Path.of(outputJar), StandardCopyOption.REPLACE_EXISTING);

        System.out.println();
        System.out.println("+---------------------------------------------------------------+");
        System.out.println("|     Patching Complete - TRUE DUAL AUTH ENABLED                |");
        System.out.println("+---------------------------------------------------------------+");
        System.out.println();
        System.out.println("Statistics:");
        System.out.println("  Classes found with auth URLs: " + foundClasses.size());
        System.out.println("  Classes patched: " + patchedClasses.size());
        System.out.println("  Total patches applied: " + patchCount);
        System.out.println("  Methods modified: " + patchedMethods.size());
        System.out.println();
        System.out.println("Found classes:");
        for (String c : foundClasses) {
            System.out.println("  - " + c);
        }
        System.out.println();
        System.out.println("The server now supports BOTH authentication sources:");
        System.out.println("  [OK] JWKS loaded from BOTH " + OFFICIAL_SESSION_URL + " AND " + FableDualAuth_SESSION_URL);
        System.out.println("  [OK] Tokens accepted from both hytale.com and *." + FableDualAuth_BASE_DOMAIN + " issuers");
        System.out.println("       (backward compatible: sessions." + FableDualAuth_BASE_DOMAIN + ", " + FableDualAuth_DOMAIN + ", etc.)");
        System.out.println("  [OK] Authorization requests routed based on token issuer");
    }

    
    private static byte[] generateDualAuthContext() {
        ClassWriter cw = new SafeClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);

        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
            CONTEXT_CLASS, null, "java/lang/Object", null);

        
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "currentIssuer", "Ljava/lang/ThreadLocal;", null, null).visitEnd();

        
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        mv.visitCode();
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/ThreadLocal");
        mv.visitInsn(Opcodes.DUP);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/ThreadLocal", "<init>", "()V", false);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, CONTEXT_CLASS, "currentIssuer", "Ljava/lang/ThreadLocal;");
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 0);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PRIVATE, "<init>", "()V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "setIssuer", "(Ljava/lang/String;)V", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, CONTEXT_CLASS, "currentIssuer", "Ljava/lang/ThreadLocal;");
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/ThreadLocal", "set", "(Ljava/lang/Object;)V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 1);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "getIssuer", "()Ljava/lang/String;", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, CONTEXT_CLASS, "currentIssuer", "Ljava/lang/ThreadLocal;");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/ThreadLocal", "get", "()Ljava/lang/Object;", false);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/String");
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "clear", "()V", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, CONTEXT_CLASS, "currentIssuer", "Ljava/lang/ThreadLocal;");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/ThreadLocal", "remove", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "isFableDualAuth", "()Z", null, null);
        mv.visitCode();
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 0);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label notNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, notNull);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(notNull);
        mv.visitFrame(Opcodes.F_APPEND, 1, new Object[]{"java/lang/String"}, 0, null);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("hytale.com");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        Label returnFalse = new Label();
        mv.visitJumpInsn(Opcodes.IFNE, returnFalse);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(returnFalse);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(2, 1);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    
    private static byte[] generateDualAuthHelper() {
        ClassWriter cw = new SafeClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);

        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
            HELPER_CLASS, null, "java/lang/Object", null);

        
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "OFFICIAL_URL", "Ljava/lang/String;", null, OFFICIAL_SESSION_URL).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "FableDualAuth_URL", "Ljava/lang/String;", null, FableDualAuth_SESSION_URL).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "OFFICIAL_ISSUER", "Ljava/lang/String;", null, OFFICIAL_ISSUER).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "FableDualAuth_ISSUER", "Ljava/lang/String;", null, FableDualAuth_ISSUER).visitEnd();

        
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PRIVATE, "<init>", "()V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "isOfficialIssuer", "(Ljava/lang/String;)Z", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label notNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, notNull);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(notNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("hytale.com");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(2, 1);
        mv.visitEnd();

        
        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "isValidIssuer", "(Ljava/lang/String;)Z", null, null);
        mv.visitCode();

        
        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Validating issuer: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0); 
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn(" (accepts: hytale.com or *." + FableDualAuth_BASE_DOMAIN + ")");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label checkNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, checkNotNull);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(checkNotNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("hytale.com");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        Label notOfficial = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, notOfficial);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(notOfficial);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn(FableDualAuth_BASE_DOMAIN);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(2, 1);
        mv.visitEnd();

        
        
        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "getSessionUrl", "()Ljava/lang/String;", null, null);
        mv.visitCode();
        
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 0);
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label getSessionUrlNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, getSessionUrlNotNull);
        mv.visitLdcInsn(OFFICIAL_SESSION_URL);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitLabel(getSessionUrlNotNull);
        mv.visitFrame(Opcodes.F_APPEND, 1, new Object[]{"java/lang/String"}, 0, null);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "isOfficialIssuer",
            "(Ljava/lang/String;)Z", false);
        Label getSessionUrlfable = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, getSessionUrlfable);
        mv.visitLdcInsn(OFFICIAL_SESSION_URL);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitLabel(getSessionUrlfable);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();

        
        
        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "getSessionUrlForIssuer", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label issuerNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, issuerNotNull);
        mv.visitLdcInsn(OFFICIAL_SESSION_URL);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitLabel(issuerNotNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "isOfficialIssuer",
            "(Ljava/lang/String;)Z", false);
        Label returnIssuer = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, returnIssuer);
        mv.visitLdcInsn(OFFICIAL_SESSION_URL);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitLabel(returnIssuer);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "resolveUrl", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "isFableDualAuth", "()Z", false);
        Label keepOriginal = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, keepOriginal);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        
        mv.visitLdcInsn("sessions.hytale.com");
        mv.visitLdcInsn(FableDualAuth_DOMAIN);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "replace",
            "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitLabel(keepOriginal);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(3, 1);
        mv.visitEnd();

        
        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "extractIssuerFromToken", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label tokenNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, tokenNotNull);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(tokenNotNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        
        Label tryStart = new Label();
        Label tryEnd = new Label();
        Label catchHandler = new Label();
        mv.visitTryCatchBlock(tryStart, tryEnd, catchHandler, "java/lang/Exception");

        mv.visitLabel(tryStart);

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitIntInsn(Opcodes.BIPUSH, '.');
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(I)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 1);

        
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        Label hasDot = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, hasDot);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(hasDot);
        mv.visitFrame(Opcodes.F_APPEND, 1, new Object[]{Opcodes.INTEGER}, 0, null);

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitIntInsn(Opcodes.BIPUSH, '.');
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IADD);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(II)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 2);

        
        mv.visitVarInsn(Opcodes.ILOAD, 2);
        Label hasSecondDot = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, hasSecondDot);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "length", "()I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 2);

        mv.visitLabel(hasSecondDot);
        mv.visitFrame(Opcodes.F_APPEND, 1, new Object[]{Opcodes.INTEGER}, 0, null);

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ILOAD, 1);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ILOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring", "(II)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 3);

        
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/util/Base64", "getUrlDecoder",
            "()Ljava/util/Base64$Decoder;", false);
        mv.visitVarInsn(Opcodes.ALOAD, 3);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/Base64$Decoder", "decode",
            "(Ljava/lang/String;)[B", false);
        mv.visitVarInsn(Opcodes.ASTORE, 4);

        
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/String");
        mv.visitInsn(Opcodes.DUP);
        mv.visitVarInsn(Opcodes.ALOAD, 4);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/nio/charset/StandardCharsets", "UTF_8",
            "Ljava/nio/charset/Charset;");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/String", "<init>",
            "([BLjava/nio/charset/Charset;)V", false);
        mv.visitVarInsn(Opcodes.ASTORE, 5);

        
        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitLdcInsn("\"iss\":");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf",
            "(Ljava/lang/String;)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 6);

        
        mv.visitVarInsn(Opcodes.ILOAD, 6);
        Label foundIss = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, foundIss);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(foundIss);
        mv.visitFrame(Opcodes.F_FULL, 7,
            new Object[]{"java/lang/String", Opcodes.INTEGER, Opcodes.INTEGER, "java/lang/String", "[B", "java/lang/String", Opcodes.INTEGER},
            0, new Object[]{});

        
        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitIntInsn(Opcodes.BIPUSH, '"');
        mv.visitVarInsn(Opcodes.ILOAD, 6);
        mv.visitIntInsn(Opcodes.BIPUSH, 6);
        mv.visitInsn(Opcodes.IADD);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(II)I", false);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ISTORE, 7);

        // int end = payload.indexOf('"', start);
        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitIntInsn(Opcodes.BIPUSH, '"');
        mv.visitVarInsn(Opcodes.ILOAD, 7);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(II)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 8);

        // if (end < 0) return null;
        mv.visitVarInsn(Opcodes.ILOAD, 8);
        Label foundEnd = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, foundEnd);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(foundEnd);
        mv.visitFrame(Opcodes.F_APPEND, 2, new Object[]{Opcodes.INTEGER, Opcodes.INTEGER}, 0, null);

        // return payload.substring(start, end);
        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitVarInsn(Opcodes.ILOAD, 7);
        mv.visitVarInsn(Opcodes.ILOAD, 8);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring", "(II)Ljava/lang/String;", false);
        mv.visitLabel(tryEnd);
        mv.visitInsn(Opcodes.ARETURN);

        // } catch (Exception e) { return null; }
        mv.visitLabel(catchHandler);
        mv.visitFrame(Opcodes.F_FULL, 1, new Object[]{"java/lang/String"}, 1, new Object[]{"java/lang/Exception"});
        mv.visitInsn(Opcodes.POP); // pop the exception
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(4, 9);
        mv.visitEnd();

        // public static void log(String msg)
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "log", "(Ljava/lang/String;)V", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>",
            "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString",
            "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println",
            "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(4, 1);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "logAuthGrant", "(Ljava/lang/String;)V", null, null);
        mv.visitCode();
        // System.out.println("[DualAuth] AuthGrant.serialize() - isFableDualAuth=" + isFableDualAuth() + ", issuer=" + getIssuer());
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] AuthGrant.serialize() - isFableDualAuth=");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "isFableDualAuth", "()Z", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Z)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn(", issuer=");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        // System.out.println("[DualAuth] Original serverIdentityToken: " + truncate(token));
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Original serverIdentityToken: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "truncateToken", "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(4, 1);
        mv.visitEnd();

        // public static void logFableDualAuthIdentity(String fableIdentity)
        // Logs the FableDualAuth identity token received from DualServerIdentity
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "logFableDualAuthIdentity", "(Ljava/lang/String;)V", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] FableDualAuth identity from DualServerIdentity: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "truncateToken", "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(4, 1);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "truncateToken", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();
        // if (token == null) return "null";
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label tokenNotNullLabel = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, tokenNotNullLabel);
        mv.visitLdcInsn("null");
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitLabel(tokenNotNullLabel);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        // if (token.length() <= 50) return token + "...";
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "length", "()I", false);
        mv.visitIntInsn(Opcodes.BIPUSH, 50);
        Label tooLong = new Label();
        mv.visitJumpInsn(Opcodes.IF_ICMPGT, tooLong);
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitLdcInsn("...");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitLabel(tooLong);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        // return token.substring(0, 50) + "...";
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitIntInsn(Opcodes.BIPUSH, 50);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring", "(II)Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitLdcInsn("...");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(4, 1);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "maybeReplaceServerIdentity", "(L" + AUTH_GRANT_CLASS + ";)V", null, null);
        mv.visitCode();

        // String authGrant = packet.authorizationGrant;
        mv.visitVarInsn(Opcodes.ALOAD, 0); // packet
        mv.visitFieldInsn(Opcodes.GETFIELD, AUTH_GRANT_CLASS, "authorizationGrant", "Ljava/lang/String;");
        mv.visitVarInsn(Opcodes.ASTORE, 1); // authGrant

        // String issuer = extractIssuerFromToken(authGrant);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "extractIssuerFromToken",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 2); // issuer

        // Log: "[DualAuth] AuthGrant.serialize() - authGrant issuer=" + issuer
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] AuthGrant.serialize() - authGrant issuer=");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn(", serverIdentityToken=");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitFieldInsn(Opcodes.GETFIELD, AUTH_GRANT_CLASS, "serverIdentityToken", "Ljava/lang/String;");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "truncateToken", "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        // if (issuer == null) return; // Can't determine, keep as-is
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        Label replaceIssuerNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, replaceIssuerNotNull);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitLabel(replaceIssuerNotNull);
        mv.visitFrame(Opcodes.F_APPEND, 2, new Object[]{"java/lang/String", "java/lang/String"}, 0, null);

        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitLdcInsn(FableDualAuth_BASE_DOMAIN);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        Label isFableDualAuth = new Label();
        mv.visitJumpInsn(Opcodes.IFNE, isFableDualAuth);
        // Log: Not FableDualAuth, keeping original
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Not FableDualAuth issuer (no " + FableDualAuth_BASE_DOMAIN + "), keeping original serverIdentityToken");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);

        mv.visitLabel(isFableDualAuth);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        // Log: FableDualAuth detected, fetching FableDualAuth identity from the authGrant's issuer
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] FableDualAuth issuer detected, fetching server identity from: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 2); // issuer
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitVarInsn(Opcodes.ALOAD, 2); // issuer
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, SERVER_IDENTITY_CLASS, "getIdentityTokenForUrl",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 3); // fableIdentity

        // Log what we got
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] FableDualAuth identity from server: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 3);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "truncateToken", "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        // if (fableIdentity == null) return;
        mv.visitVarInsn(Opcodes.ALOAD, 3);
        Label fableNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, fableNotNull);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] WARNING: Failed to get FableDualAuth identity, keeping original");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);

        mv.visitLabel(fableNotNull);
        mv.visitFrame(Opcodes.F_APPEND, 1, new Object[]{"java/lang/String"}, 0, null);

        // Log: Replacing serverIdentityToken
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Replacing serverIdentityToken with FableDualAuth identity");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        // packet.serverIdentityToken = fableIdentity;
        mv.visitVarInsn(Opcodes.ALOAD, 0); // packet
        mv.visitVarInsn(Opcodes.ALOAD, 3); // fableIdentity
        mv.visitFieldInsn(Opcodes.PUTFIELD, AUTH_GRANT_CLASS, "serverIdentityToken", "Ljava/lang/String;");

        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(4, 4);
        mv.visitEnd();

        // public static String getSessionUrlForToken(String token)
        // Extracts issuer from token and returns the correct session URL
        // Used for token refresh to route to the correct backend
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "getSessionUrlForToken", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();

        // String issuer = extractIssuerFromToken(token);
        mv.visitVarInsn(Opcodes.ALOAD, 0); // token
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "extractIssuerFromToken",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 1); // issuer

        // Log the decision
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] getSessionUrlForToken - issuer=");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        // return getSessionUrlForIssuer(issuer);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, HELPER_CLASS, "getSessionUrlForIssuer",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(4, 2);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] generateDualJwksFetcher() {
        ClassWriter cw = new SafeClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);

        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
            JWKS_FETCHER_CLASS, null, "java/lang/Object", null);

        // Static fields for URLs
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "OFFICIAL_JWKS_URL", "Ljava/lang/String;", null, OFFICIAL_SESSION_URL + "/.well-known/jwks.json").visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "FableDualAuth_JWKS_URL", "Ljava/lang/String;", null, FableDualAuth_SESSION_URL + "/.well-known/jwks.json").visitEnd();

        // Private constructor
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PRIVATE, "<init>", "()V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();

        // public static String fetchJwksJson(String url)
        // Fetches JWKS JSON from a single URL
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "fetchJwksJson", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();

        // System.out.println("[DualAuth] Fetching JWKS from: " + url);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Fetching JWKS from: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0); // url parameter
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        // HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        // Note: HttpClient.newBuilder() is a static method on an abstract class, so itf=false
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpClient", "newBuilder",
            "()Ljava/net/http/HttpClient$Builder;", false);
        mv.visitLdcInsn(5L);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/time/Duration", "ofSeconds",
            "(J)Ljava/time/Duration;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpClient$Builder", "connectTimeout",
            "(Ljava/time/Duration;)Ljava/net/http/HttpClient$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpClient$Builder", "build",
            "()Ljava/net/http/HttpClient;", true);
        mv.visitVarInsn(Opcodes.ASTORE, 1);

        // HttpRequest request = HttpRequest.newBuilder()
        //     .uri(URI.create(url))
        //     .header("Accept", "application/json")
        //     .timeout(Duration.ofSeconds(5))
        //     .GET()
        //     .build();
        // Note: HttpRequest.newBuilder() is a static method on an abstract class, so itf=false
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpRequest", "newBuilder",
            "()Ljava/net/http/HttpRequest$Builder;", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/URI", "create",
            "(Ljava/lang/String;)Ljava/net/URI;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "uri",
            "(Ljava/net/URI;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitLdcInsn("Accept");
        mv.visitLdcInsn("application/json");
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "header",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitLdcInsn(5L);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/time/Duration", "ofSeconds",
            "(J)Ljava/time/Duration;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "timeout",
            "(Ljava/time/Duration;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "GET",
            "()Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "build",
            "()Ljava/net/http/HttpRequest;", true);
        mv.visitVarInsn(Opcodes.ASTORE, 2);

        // HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        // Note: BodyHandlers.ofString() is a static method on a class, so itf=false
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpResponse$BodyHandlers", "ofString",
            "()Ljava/net/http/HttpResponse$BodyHandler;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/net/http/HttpClient", "send",
            "(Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse$BodyHandler;)Ljava/net/http/HttpResponse;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 3);

        // if (response.statusCode() != 200) return null;
        mv.visitVarInsn(Opcodes.ALOAD, 3);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpResponse", "statusCode", "()I", true);
        mv.visitIntInsn(Opcodes.SIPUSH, 200);
        Label statusOk = new Label();
        mv.visitJumpInsn(Opcodes.IF_ICMPEQ, statusOk);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(statusOk);
        mv.visitFrame(Opcodes.F_APPEND, 3, new Object[]{"java/net/http/HttpClient", "java/net/http/HttpRequest", "java/net/http/HttpResponse"}, 0, null);

        // return (String) response.body();
        mv.visitVarInsn(Opcodes.ALOAD, 3);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpResponse", "body", "()Ljava/lang/Object;", true);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/String");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(4, 4);
        mv.visitEnd();

        // public static String fetchMergedJwksJson()
        // Fetches JWKS from both backends and merges them
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "fetchMergedJwksJson", "()Ljava/lang/String;", null, null);
        mv.visitCode();

        // Print detailed log message with configured URLs
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Fetching JWKS from both backends...");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        // Print Official JWKS URL
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Official JWKS URL: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, JWKS_FETCHER_CLASS, "OFFICIAL_JWKS_URL", "Ljava/lang/String;");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        // Print FableDualAuth JWKS URL
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] FableDualAuth JWKS URL: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, JWKS_FETCHER_CLASS, "FableDualAuth_JWKS_URL", "Ljava/lang/String;");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitFieldInsn(Opcodes.GETSTATIC, JWKS_FETCHER_CLASS, "OFFICIAL_JWKS_URL", "Ljava/lang/String;");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, JWKS_FETCHER_CLASS, "fetchJwksJson",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 0);

        mv.visitFieldInsn(Opcodes.GETSTATIC, JWKS_FETCHER_CLASS, "FableDualAuth_JWKS_URL", "Ljava/lang/String;");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, JWKS_FETCHER_CLASS, "fetchJwksJson",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 1);

        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Official JWKS: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label officialNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, officialNotNull);
        mv.visitLdcInsn("FAILED");
        Label afterOfficialCheck = new Label();
        mv.visitJumpInsn(Opcodes.GOTO, afterOfficialCheck);
        mv.visitLabel(officialNotNull);
        mv.visitFrame(Opcodes.F_FULL, 2, new Object[]{"java/lang/String", "java/lang/String"}, 3,
            new Object[]{"java/io/PrintStream", "java/lang/StringBuilder", "java/lang/StringBuilder"});
        mv.visitLdcInsn("OK");
        mv.visitLabel(afterOfficialCheck);
        mv.visitFrame(Opcodes.F_FULL, 2, new Object[]{"java/lang/String", "java/lang/String"}, 4,
            new Object[]{"java/io/PrintStream", "java/lang/StringBuilder", "java/lang/StringBuilder", "java/lang/String"});
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] FableDualAuth JWKS: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        Label fableNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, fableNotNull);
        mv.visitLdcInsn("FAILED");
        Label afterfableCheck = new Label();
        mv.visitJumpInsn(Opcodes.GOTO, afterfableCheck);
        mv.visitLabel(fableNotNull);
        mv.visitFrame(Opcodes.F_FULL, 2, new Object[]{"java/lang/String", "java/lang/String"}, 3,
            new Object[]{"java/io/PrintStream", "java/lang/StringBuilder", "java/lang/StringBuilder"});
        mv.visitLdcInsn("OK");
        mv.visitLabel(afterfableCheck);
        mv.visitFrame(Opcodes.F_FULL, 2, new Object[]{"java/lang/String", "java/lang/String"}, 4,
            new Object[]{"java/io/PrintStream", "java/lang/StringBuilder", "java/lang/StringBuilder", "java/lang/String"});
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, JWKS_FETCHER_CLASS, "mergeJwks",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(5, 2);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "mergeJwks", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label json1NotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, json1NotNull);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        Label json2NotNullAlone = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, json2NotNullAlone);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(json2NotNullAlone);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(json1NotNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        mv.visitVarInsn(Opcodes.ALOAD, 1);
        Label bothNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, bothNotNull);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(bothNotNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("\"keys\":");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(Ljava/lang/String;)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 2);

        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitLdcInsn("\"keys\":");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(Ljava/lang/String;)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 3);

        mv.visitVarInsn(Opcodes.ILOAD, 2);
        Label idx1Ok = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, idx1Ok);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(idx1Ok);
        mv.visitFrame(Opcodes.F_APPEND, 2, new Object[]{Opcodes.INTEGER, Opcodes.INTEGER}, 0, null);

        mv.visitVarInsn(Opcodes.ILOAD, 3);
        Label idx2Ok = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, idx2Ok);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(idx2Ok);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitIntInsn(Opcodes.BIPUSH, '[');
        mv.visitVarInsn(Opcodes.ILOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(II)I", false);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ISTORE, 4);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitIntInsn(Opcodes.BIPUSH, ']');
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "lastIndexOf", "(I)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 5);

        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitIntInsn(Opcodes.BIPUSH, '[');
        mv.visitVarInsn(Opcodes.ILOAD, 3);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(II)I", false);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ISTORE, 6);

        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitIntInsn(Opcodes.BIPUSH, ']');
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "lastIndexOf", "(I)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 7);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ILOAD, 4);
        mv.visitVarInsn(Opcodes.ILOAD, 5);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring", "(II)Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "trim", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 8);

        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitVarInsn(Opcodes.ILOAD, 6);
        mv.visitVarInsn(Opcodes.ILOAD, 7);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring", "(II)Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "trim", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 9);

        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false);
        mv.visitVarInsn(Opcodes.ASTORE, 10);

        mv.visitVarInsn(Opcodes.ALOAD, 10);
        mv.visitLdcInsn("{\"keys\":[");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitInsn(Opcodes.POP);

        mv.visitVarInsn(Opcodes.ALOAD, 8);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "isEmpty", "()Z", false);
        Label keys1Empty = new Label();
        mv.visitJumpInsn(Opcodes.IFNE, keys1Empty);
        mv.visitVarInsn(Opcodes.ALOAD, 10);
        mv.visitVarInsn(Opcodes.ALOAD, 8);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitInsn(Opcodes.POP);

        mv.visitLabel(keys1Empty);
        mv.visitFrame(Opcodes.F_FULL, 11,
            new Object[]{"java/lang/String", "java/lang/String", Opcodes.INTEGER, Opcodes.INTEGER,
                Opcodes.INTEGER, Opcodes.INTEGER, Opcodes.INTEGER, Opcodes.INTEGER,
                "java/lang/String", "java/lang/String", "java/lang/StringBuilder"},
            0, new Object[]{});

        mv.visitVarInsn(Opcodes.ALOAD, 8);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "isEmpty", "()Z", false);
        Label skipComma = new Label();
        mv.visitJumpInsn(Opcodes.IFNE, skipComma);
        mv.visitVarInsn(Opcodes.ALOAD, 9);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "isEmpty", "()Z", false);
        mv.visitJumpInsn(Opcodes.IFNE, skipComma);
        mv.visitVarInsn(Opcodes.ALOAD, 10);
        mv.visitLdcInsn(",");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitInsn(Opcodes.POP);

        mv.visitLabel(skipComma);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        mv.visitVarInsn(Opcodes.ALOAD, 9);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "isEmpty", "()Z", false);
        Label keys2Empty = new Label();
        mv.visitJumpInsn(Opcodes.IFNE, keys2Empty);
        mv.visitVarInsn(Opcodes.ALOAD, 10);
        mv.visitVarInsn(Opcodes.ALOAD, 9);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitInsn(Opcodes.POP);

        mv.visitLabel(keys2Empty);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        mv.visitVarInsn(Opcodes.ALOAD, 10);
        mv.visitLdcInsn("]}");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitInsn(Opcodes.POP);

        mv.visitVarInsn(Opcodes.ALOAD, 10);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 11);

        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Merged JWKS with keys from both backends");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitVarInsn(Opcodes.ALOAD, 11);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(4, 12);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] generateDualServerIdentity() {
        ClassWriter cw = new SafeClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);

        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
            SERVER_IDENTITY_CLASS, null, "java/lang/Object", null);

        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_VOLATILE,
            "fableIdentityToken", "Ljava/lang/String;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_VOLATILE,
            "fableSessionToken", "Ljava/lang/String;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
            "lastFetchTime", "J", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "CACHE_TTL_MS", "J", null, 300000L).visitEnd(); // 5 minutes

        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "FableDualAuth_SESSION_URL", "Ljava/lang/String;", null, FableDualAuth_SESSION_URL).visitEnd();

        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PRIVATE, "<init>", "()V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNCHRONIZED,
            "getFableDualAuthIdentityToken", "()Ljava/lang/String;", null, null);
        mv.visitCode();

        mv.visitFieldInsn(Opcodes.GETSTATIC, SERVER_IDENTITY_CLASS, "fableIdentityToken", "Ljava/lang/String;");
        Label fetchNew = new Label();
        mv.visitJumpInsn(Opcodes.IFNULL, fetchNew);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "currentTimeMillis", "()J", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, SERVER_IDENTITY_CLASS, "lastFetchTime", "J");
        mv.visitInsn(Opcodes.LSUB);
        mv.visitFieldInsn(Opcodes.GETSTATIC, SERVER_IDENTITY_CLASS, "CACHE_TTL_MS", "J");
        mv.visitInsn(Opcodes.LCMP);
        mv.visitJumpInsn(Opcodes.IFGE, fetchNew);
        mv.visitFieldInsn(Opcodes.GETSTATIC, SERVER_IDENTITY_CLASS, "fableIdentityToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(fetchNew);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        mv.visitMethodInsn(Opcodes.INVOKESTATIC, SERVER_IDENTITY_CLASS, "fetchFableDualAuthServerIdentity", "()V", false);

        mv.visitFieldInsn(Opcodes.GETSTATIC, SERVER_IDENTITY_CLASS, "fableIdentityToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(4, 0);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "getIdentityTokenForUrl", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label urlNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, urlNotNull);
        mv.visitLdcInsn(FableDualAuth_SESSION_URL);
        mv.visitVarInsn(Opcodes.ASTORE, 0);
        mv.visitLabel(urlNotNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, SERVER_IDENTITY_CLASS, "fetchIdentityFromUrl",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(1, 1);
        mv.visitEnd();


        mv = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
            "fetchIdentityFromUrl", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();
        generateFetchIdentityFromUrlBody(mv);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
            "fetchFableDualAuthServerIdentity", "()V", null, null);
        mv.visitCode();

        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Fetching FableDualAuth server identity from " + FableDualAuth_SESSION_URL + "...");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpClient", "newBuilder",
            "()Ljava/net/http/HttpClient$Builder;", false);
        mv.visitLdcInsn(5L);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/time/Duration", "ofSeconds",
            "(J)Ljava/time/Duration;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpClient$Builder", "connectTimeout",
            "(Ljava/time/Duration;)Ljava/net/http/HttpClient$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpClient$Builder", "build",
            "()Ljava/net/http/HttpClient;", true);
        mv.visitVarInsn(Opcodes.ASTORE, 0);

        mv.visitMethodInsn(Opcodes.INVOKESTATIC, SERVER_IDENTITY_CLASS, "getServerUuid",
            "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 1);

        // String jsonBody = "{\"uuid\":\"" + serverUuid + "\"}";
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("{\"uuid\":\"");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn("\"}");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 2); 

        // HttpRequest request = HttpRequest.newBuilder()
        //     .uri(URI.create(FableDualAuth_SESSION_URL + "/game-session/new"))
        //     .header("Content-Type", "application/json")
        //     .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
        //     .build();
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpRequest", "newBuilder",
            "()Ljava/net/http/HttpRequest$Builder;", false);
        mv.visitLdcInsn(FableDualAuth_SESSION_URL + "/game-session/new");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/URI", "create",
            "(Ljava/lang/String;)Ljava/net/URI;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "uri",
            "(Ljava/net/URI;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitLdcInsn("Content-Type");
        mv.visitLdcInsn("application/json");
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "header",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpRequest$BodyPublishers", "ofString",
            "(Ljava/lang/String;)Ljava/net/http/HttpRequest$BodyPublisher;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "POST",
            "(Ljava/net/http/HttpRequest$BodyPublisher;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "build",
            "()Ljava/net/http/HttpRequest;", true);
        mv.visitVarInsn(Opcodes.ASTORE, 3);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ALOAD, 3); 
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpResponse$BodyHandlers", "ofString",
            "()Ljava/net/http/HttpResponse$BodyHandler;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/net/http/HttpClient", "send",
            "(Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse$BodyHandler;)Ljava/net/http/HttpResponse;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 4);

        mv.visitVarInsn(Opcodes.ALOAD, 4);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpResponse", "statusCode", "()I", true);
        mv.visitIntInsn(Opcodes.SIPUSH, 200);
        Label notOk = new Label();
        mv.visitJumpInsn(Opcodes.IF_ICMPNE, notOk);

        mv.visitVarInsn(Opcodes.ALOAD, 4);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpResponse", "body", "()Ljava/lang/Object;", true);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/String");
        mv.visitVarInsn(Opcodes.ASTORE, 5);

        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitLdcInsn("\"identityToken\":\"");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(Ljava/lang/String;)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 6);

        mv.visitVarInsn(Opcodes.ILOAD, 6);
        Label noIdentityToken = new Label();
        mv.visitJumpInsn(Opcodes.IFLT, noIdentityToken);

        mv.visitVarInsn(Opcodes.ILOAD, 6);
        mv.visitIntInsn(Opcodes.BIPUSH, 17);
        mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ISTORE, 7); 

        
        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitIntInsn(Opcodes.BIPUSH, '"');
        mv.visitVarInsn(Opcodes.ILOAD, 7);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(II)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 8);

        mv.visitVarInsn(Opcodes.ILOAD, 8);
        mv.visitVarInsn(Opcodes.ILOAD, 7);
        mv.visitJumpInsn(Opcodes.IF_ICMPLE, noIdentityToken);

        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitVarInsn(Opcodes.ILOAD, 7);
        mv.visitVarInsn(Opcodes.ILOAD, 8);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring", "(II)Ljava/lang/String;", false);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, SERVER_IDENTITY_CLASS, "fableIdentityToken", "Ljava/lang/String;");

        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "currentTimeMillis", "()J", false);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, SERVER_IDENTITY_CLASS, "lastFetchTime", "J");

        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Successfully obtained FableDualAuth server identity");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitLabel(noIdentityToken);
        mv.visitFrame(Opcodes.F_APPEND, 3, new Object[]{"java/net/http/HttpClient", "java/lang/String", "java/lang/String"}, 0, null);

        mv.visitLabel(notOk);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(5, 9);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
            "getServerUuid", "()Ljava/lang/String;", null, null);
        mv.visitCode();

        mv.visitLdcInsn("HYTALE_SERVER_AUDIENCE");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "getenv",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 0);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label noEnv = new Label();
        mv.visitJumpInsn(Opcodes.IFNULL, noEnv);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(noEnv);
        mv.visitFrame(Opcodes.F_APPEND, 1, new Object[]{"java/lang/String"}, 0, null);

        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/util/UUID", "randomUUID", "()Ljava/util/UUID;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/UUID", "toString", "()Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(1, 1);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static void generateFetchIdentityFromUrlBody(MethodVisitor mv) {

        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Fetching identity from: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        Label tryStart = new Label();
        Label tryEnd = new Label();
        Label catchHandler = new Label();
        mv.visitTryCatchBlock(tryStart, tryEnd, catchHandler, "java/lang/Exception");
        mv.visitLabel(tryStart);

        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpClient", "newBuilder",
            "()Ljava/net/http/HttpClient$Builder;", false);
        mv.visitLdcInsn(5L);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/time/Duration", "ofSeconds",
            "(J)Ljava/time/Duration;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpClient$Builder", "connectTimeout",
            "(Ljava/time/Duration;)Ljava/net/http/HttpClient$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpClient$Builder", "build",
            "()Ljava/net/http/HttpClient;", true);
        mv.visitVarInsn(Opcodes.ASTORE, 1);

        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/util/UUID", "randomUUID", "()Ljava/util/UUID;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/UUID", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 2);

        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("{\"uuid\":\"");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn("\"}");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 3);

        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn("/game-session/new");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 4);

        // HttpRequest request = HttpRequest.newBuilder()
        //     .uri(URI.create(url))
        //     .header("Content-Type", "application/json")
        //     .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
        //     .build();
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpRequest", "newBuilder",
            "()Ljava/net/http/HttpRequest$Builder;", false);
        mv.visitVarInsn(Opcodes.ALOAD, 4);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/URI", "create",
            "(Ljava/lang/String;)Ljava/net/URI;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "uri",
            "(Ljava/net/URI;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitLdcInsn("Content-Type");
        mv.visitLdcInsn("application/json");
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "header",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitVarInsn(Opcodes.ALOAD, 3);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpRequest$BodyPublishers", "ofString",
            "(Ljava/lang/String;)Ljava/net/http/HttpRequest$BodyPublisher;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "POST",
            "(Ljava/net/http/HttpRequest$BodyPublisher;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "build",
            "()Ljava/net/http/HttpRequest;", true);
        mv.visitVarInsn(Opcodes.ASTORE, 5);

        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpResponse$BodyHandlers", "ofString",
            "()Ljava/net/http/HttpResponse$BodyHandler;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/net/http/HttpClient", "send",
            "(Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse$BodyHandler;)Ljava/net/http/HttpResponse;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 6);

        mv.visitVarInsn(Opcodes.ALOAD, 6);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpResponse", "statusCode", "()I", true);
        mv.visitIntInsn(Opcodes.SIPUSH, 200);
        Label statusOk = new Label();
        mv.visitJumpInsn(Opcodes.IF_ICMPEQ, statusOk);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(statusOk);
        mv.visitFrame(Opcodes.F_FULL, 7,
            new Object[]{"java/lang/String", "java/net/http/HttpClient", "java/lang/String",
                "java/lang/String", "java/lang/String", "java/net/http/HttpRequest", "java/net/http/HttpResponse"},
            0, null);

        // String body = (String) response.body();
        mv.visitVarInsn(Opcodes.ALOAD, 6);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpResponse", "body", "()Ljava/lang/Object;", true);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/String");
        mv.visitVarInsn(Opcodes.ASTORE, 7);

        // int idx = body.indexOf("\"identityToken\":\"");
        mv.visitVarInsn(Opcodes.ALOAD, 7);
        mv.visitLdcInsn("\"identityToken\":\"");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(Ljava/lang/String;)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 8);

        mv.visitVarInsn(Opcodes.ILOAD, 8);
        Label idxOk = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, idxOk);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(idxOk);
        mv.visitFrame(Opcodes.F_FULL, 9,
            new Object[]{"java/lang/String", "java/net/http/HttpClient", "java/lang/String",
                "java/lang/String", "java/lang/String", "java/net/http/HttpRequest",
                "java/net/http/HttpResponse", "java/lang/String", Opcodes.INTEGER},
            0, null);

        // int start = idx + 17; // length of "\"identityToken\":\""
        mv.visitVarInsn(Opcodes.ILOAD, 8);
        mv.visitIntInsn(Opcodes.BIPUSH, 17);
        mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ISTORE, 9);

        mv.visitVarInsn(Opcodes.ALOAD, 7);
        mv.visitIntInsn(Opcodes.BIPUSH, '"');
        mv.visitVarInsn(Opcodes.ILOAD, 9);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(II)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 10); 

        
        mv.visitVarInsn(Opcodes.ILOAD, 10);
        Label endOk = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, endOk);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(endOk);
        mv.visitFrame(Opcodes.F_FULL, 11,
            new Object[]{"java/lang/String", "java/net/http/HttpClient", "java/lang/String",
                "java/lang/String", "java/lang/String", "java/net/http/HttpRequest",
                "java/net/http/HttpResponse", "java/lang/String", Opcodes.INTEGER,
                Opcodes.INTEGER, Opcodes.INTEGER},
            0, null);

        
        mv.visitVarInsn(Opcodes.ALOAD, 7);
        mv.visitVarInsn(Opcodes.ILOAD, 9);
        mv.visitVarInsn(Opcodes.ILOAD, 10);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring", "(II)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 11); 

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Successfully obtained identity from URL");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitLabel(tryEnd);
        
        mv.visitVarInsn(Opcodes.ALOAD, 11);
        mv.visitInsn(Opcodes.ARETURN);

        
        mv.visitLabel(catchHandler);
        mv.visitFrame(Opcodes.F_FULL, 1, new Object[]{"java/lang/String"}, 1, new Object[]{"java/lang/Exception"});
        mv.visitVarInsn(Opcodes.ASTORE, 1); 

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Error fetching identity: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Exception", "getMessage", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(4, 12);
    }

    
    private static byte[] generateDualServerTokenManager() {
        ClassWriter cw = new SafeClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);

        cw.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_FINAL,
            TOKEN_MANAGER_CLASS, null, "java/lang/Object", null);

        
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_VOLATILE,
            "officialSessionToken", "Ljava/lang/String;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_VOLATILE,
            "officialIdentityToken", "Ljava/lang/String;", null, null).visitEnd();

        
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_VOLATILE,
            "fableSessionToken", "Ljava/lang/String;", null, null).visitEnd();
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_VOLATILE,
            "fableIdentityToken", "Ljava/lang/String;", null, null).visitEnd();

        
        cw.visitField(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_VOLATILE,
            "fableTokensFetched", "Z", null, null).visitEnd();

        
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "FableDualAuth_AUTH_URL", "Ljava/lang/String;", null, FableDualAuth_SESSION_URL).visitEnd();
        cw.visitField(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_FINAL,
            "OFFICIAL_AUTH_URL", "Ljava/lang/String;", null, OFFICIAL_SESSION_URL).visitEnd();

        
        MethodVisitor mv = cw.visitMethod(Opcodes.ACC_PRIVATE, "<init>", "()V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNCHRONIZED,
            "setOfficialTokens", "(Ljava/lang/String;Ljava/lang/String;)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, TOKEN_MANAGER_CLASS, "officialSessionToken", "Ljava/lang/String;");
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, TOKEN_MANAGER_CLASS, "officialIdentityToken", "Ljava/lang/String;");
        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Official tokens set (from /auth login)");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 2);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNCHRONIZED,
            "setFableDualAuthTokens", "(Ljava/lang/String;Ljava/lang/String;)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, TOKEN_MANAGER_CLASS, "fableSessionToken", "Ljava/lang/String;");
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, TOKEN_MANAGER_CLASS, "fableIdentityToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitFieldInsn(Opcodes.PUTSTATIC, TOKEN_MANAGER_CLASS, "fableTokensFetched", "Z");
        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] FableDualAuth tokens set (auto-fetched from " + FableDualAuth_SESSION_URL + ")");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(2, 2);
        mv.visitEnd();

        
        
        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "getSessionTokenForIssuer", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label issuerNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, issuerNotNull);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 0);
        mv.visitLabel(issuerNotNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] getSessionTokenForIssuer called with issuer: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        
        
        
        
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label issuerNotNull2 = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, issuerNotNull2);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "officialSessionToken", "Ljava/lang/String;");
        Label returnOfficialIfAvailable = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, returnOfficialIfAvailable);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] No issuer provided and no official token, using FableDualAuth token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableSessionToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(returnOfficialIfAvailable);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] No issuer provided, using official token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "officialSessionToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(issuerNotNull2);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("nostep.xyz");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        Label issuerIsFableDualAuth = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, issuerIsFableDualAuth);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Issuer is FableDualAuth, using FableDualAuth token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableSessionToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(issuerIsFableDualAuth);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("hytale.com");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        Label issuerIsOfficial = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, issuerIsOfficial);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "officialSessionToken", "Ljava/lang/String;");
        Label hasOfficialToken = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, hasOfficialToken);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] WARNING: Official token requested for hytale.com issuer but not available, falling back to FableDualAuth token. Use /auth login to get official tokens.");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableSessionToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(hasOfficialToken);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Issuer is official hytale.com, using official token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "officialSessionToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(issuerIsOfficial);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Unknown issuer '");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn("', falling back to FableDualAuth token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableSessionToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitMaxs(4, 1);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "getIdentityTokenForIssuer", "(Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();
        
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label idIssuerNotNull = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, idIssuerNotNull);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 0);
        mv.visitLabel(idIssuerNotNull);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        
        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] getIdentityTokenForIssuer called with issuer: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label checkOfficial2 = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, checkOfficial2);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] No issuer provided for identity token, defaulting to FableDualAuth");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableIdentityToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);
        
        mv.visitLabel(checkOfficial2);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        
        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("nostep.xyz");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        Label identityIssuerIsFableDualAuth = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, identityIssuerIsFableDualAuth);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Issuer is FableDualAuth, using FableDualAuth identity token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableIdentityToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(identityIssuerIsFableDualAuth);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitLdcInsn("hytale.com");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "contains",
            "(Ljava/lang/CharSequence;)Z", false);
        Label identityIssuerIsOfficial = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, identityIssuerIsOfficial);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "officialIdentityToken", "Ljava/lang/String;");
        Label hasOfficialIdentityToken = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, hasOfficialIdentityToken);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] WARNING: Official identity token requested but not available, using FableDualAuth identity token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableIdentityToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(hasOfficialIdentityToken);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Issuer is official hytale.com, using official identity token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "officialIdentityToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(identityIssuerIsOfficial);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Unknown issuer '");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn("', falling back to FableDualAuth identity token");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableIdentityToken", "Ljava/lang/String;");
        mv.visitInsn(Opcodes.ARETURN);
        
        mv.visitMaxs(4, 1);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "hasOfficialTokens", "()Z", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "officialSessionToken", "Ljava/lang/String;");
        Label noOfficial = new Label();
        mv.visitJumpInsn(Opcodes.IFNULL, noOfficial);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(noOfficial);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();

        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "hasFableDualAuthTokens", "()Z", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableSessionToken", "Ljava/lang/String;");
        Label noFableDualAuth = new Label();
        mv.visitJumpInsn(Opcodes.IFNULL, noFableDualAuth);
        mv.visitInsn(Opcodes.ICONST_1);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitLabel(noFableDualAuth);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitInsn(Opcodes.ICONST_0);
        mv.visitInsn(Opcodes.IRETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();

        
        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC | Opcodes.ACC_SYNCHRONIZED,
            "ensureFableDualAuthTokens", "()V", null, null);
        mv.visitCode();
        
        mv.visitFieldInsn(Opcodes.GETSTATIC, TOKEN_MANAGER_CLASS, "fableTokensFetched", "Z");
        Label needFetch = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, needFetch);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitLabel(needFetch);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "fetchFableDualAuthTokens", "()V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();

        
        
        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "fetchFableDualAuthTokens", "()V", null, null);
        mv.visitCode();

        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Auto-fetching FableDualAuth server tokens from " + FableDualAuth_SESSION_URL + "/server/auto-auth...");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        
        Label tryStart = new Label();
        Label tryEnd = new Label();
        Label catchHandler = new Label();
        mv.visitTryCatchBlock(tryStart, tryEnd, catchHandler, "java/lang/Exception");
        mv.visitLabel(tryStart);

        
        
        mv.visitLdcInsn("HYTALE_SERVER_AUDIENCE");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "getenv",
            "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 0); 
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        Label hasUuid = new Label();
        mv.visitJumpInsn(Opcodes.IFNONNULL, hasUuid);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/util/UUID", "randomUUID", "()Ljava/util/UUID;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/util/UUID", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 0);
        mv.visitLabel(hasUuid);
        mv.visitFrame(Opcodes.F_APPEND, 1, new Object[]{"java/lang/String"}, 0, null);

        
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpClient", "newBuilder",
            "()Ljava/net/http/HttpClient$Builder;", false);
        mv.visitLdcInsn(10L);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/time/Duration", "ofSeconds",
            "(J)Ljava/time/Duration;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpClient$Builder", "connectTimeout",
            "(Ljava/time/Duration;)Ljava/net/http/HttpClient$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpClient$Builder", "build",
            "()Ljava/net/http/HttpClient;", true);
        mv.visitVarInsn(Opcodes.ASTORE, 1); 

        
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("{\"server_id\":\"");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn("\"}");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 2); 

        
        
        
        
        
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpRequest", "newBuilder",
            "()Ljava/net/http/HttpRequest$Builder;", false);
        mv.visitLdcInsn(FableDualAuth_SESSION_URL + "/server/auto-auth");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/URI", "create",
            "(Ljava/lang/String;)Ljava/net/URI;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "uri",
            "(Ljava/net/URI;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitLdcInsn("Content-Type");
        mv.visitLdcInsn("application/json");
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "header",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpRequest$BodyPublishers", "ofString",
            "(Ljava/lang/String;)Ljava/net/http/HttpRequest$BodyPublisher;", false);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "POST",
            "(Ljava/net/http/HttpRequest$BodyPublisher;)Ljava/net/http/HttpRequest$Builder;", true);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpRequest$Builder", "build",
            "()Ljava/net/http/HttpRequest;", true);
        mv.visitVarInsn(Opcodes.ASTORE, 3); 

        
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitVarInsn(Opcodes.ALOAD, 3);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/net/http/HttpResponse$BodyHandlers", "ofString",
            "()Ljava/net/http/HttpResponse$BodyHandler;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/net/http/HttpClient", "send",
            "(Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse$BodyHandler;)Ljava/net/http/HttpResponse;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 4); 

        
        mv.visitVarInsn(Opcodes.ALOAD, 4);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpResponse", "statusCode", "()I", true);
        mv.visitIntInsn(Opcodes.SIPUSH, 200);
        Label notOk = new Label();
        mv.visitJumpInsn(Opcodes.IF_ICMPNE, notOk);

        
        mv.visitVarInsn(Opcodes.ALOAD, 4);
        mv.visitMethodInsn(Opcodes.INVOKEINTERFACE, "java/net/http/HttpResponse", "body", "()Ljava/lang/Object;", true);
        mv.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/String");
        mv.visitVarInsn(Opcodes.ASTORE, 5); 

        
        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitLdcInsn("sessionToken");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "extractJsonField",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 6); 

        
        mv.visitVarInsn(Opcodes.ALOAD, 5);
        mv.visitLdcInsn("identityToken");
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "extractJsonField",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 7); 

        
        mv.visitVarInsn(Opcodes.ALOAD, 6);
        mv.visitVarInsn(Opcodes.ALOAD, 7);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "setFableDualAuthTokens",
            "(Ljava/lang/String;Ljava/lang/String;)V", false);

        mv.visitLabel(notOk);
        mv.visitFrame(Opcodes.F_FULL, 5,
            new Object[]{"java/lang/String", "java/net/http/HttpClient", "java/lang/String",
                "java/net/http/HttpRequest", "java/net/http/HttpResponse"},
            0, new Object[]{});

        mv.visitLabel(tryEnd);
        Label afterCatch = new Label();
        mv.visitJumpInsn(Opcodes.GOTO, afterCatch);

        
        mv.visitLabel(catchHandler);
        mv.visitFrame(Opcodes.F_FULL, 0, new Object[]{}, 1, new Object[]{"java/lang/Exception"});
        mv.visitVarInsn(Opcodes.ASTORE, 0);
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "err", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Failed to fetch FableDualAuth tokens: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Exception", "getMessage", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitLabel(afterCatch);
        mv.visitFrame(Opcodes.F_SAME, 0, null, 0, null);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(5, 8);
        mv.visitEnd();

        
        
        mv = cw.visitMethod(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
            "extractJsonField", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", null, null);
        mv.visitCode();
        
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("\"");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitVarInsn(Opcodes.ALOAD, 1);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn("\":\"");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitVarInsn(Opcodes.ASTORE, 2); 

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(Ljava/lang/String;)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 3); 

        
        mv.visitVarInsn(Opcodes.ILOAD, 3);
        Label foundIdx = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, foundIdx);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(foundIdx);
        mv.visitFrame(Opcodes.F_APPEND, 2, new Object[]{"java/lang/String", Opcodes.INTEGER}, 0, null);

        
        mv.visitVarInsn(Opcodes.ILOAD, 3);
        mv.visitVarInsn(Opcodes.ALOAD, 2);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "length", "()I", false);
        mv.visitInsn(Opcodes.IADD);
        mv.visitVarInsn(Opcodes.ISTORE, 4); 

        
        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitIntInsn(Opcodes.BIPUSH, '"');
        mv.visitVarInsn(Opcodes.ILOAD, 4);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "indexOf", "(II)I", false);
        mv.visitVarInsn(Opcodes.ISTORE, 5);

        mv.visitVarInsn(Opcodes.ILOAD, 5);
        Label foundEnd = new Label();
        mv.visitJumpInsn(Opcodes.IFGE, foundEnd);
        mv.visitInsn(Opcodes.ACONST_NULL);
        mv.visitInsn(Opcodes.ARETURN);

        mv.visitLabel(foundEnd);
        mv.visitFrame(Opcodes.F_APPEND, 2, new Object[]{Opcodes.INTEGER, Opcodes.INTEGER}, 0, null);

        mv.visitVarInsn(Opcodes.ALOAD, 0);
        mv.visitVarInsn(Opcodes.ILOAD, 4);
        mv.visitVarInsn(Opcodes.ILOAD, 5);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "substring", "(II)Ljava/lang/String;", false);
        mv.visitInsn(Opcodes.ARETURN);
        mv.visitMaxs(3, 6);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "logStatus", "()V", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] Token Status:");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("  Official tokens: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "hasOfficialTokens", "()Z", false);
        Label hasOfficialLabel = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, hasOfficialLabel);
        mv.visitLdcInsn("present");
        Label afterOfficialLabel = new Label();
        mv.visitJumpInsn(Opcodes.GOTO, afterOfficialLabel);
        mv.visitLabel(hasOfficialLabel);
        mv.visitFrame(Opcodes.F_FULL, 0, new Object[]{}, 3,
            new Object[]{"java/io/PrintStream", "java/lang/StringBuilder", "java/lang/StringBuilder"});
        mv.visitLdcInsn("missing");
        mv.visitLabel(afterOfficialLabel);
        mv.visitFrame(Opcodes.F_FULL, 0, new Object[]{}, 4,
            new Object[]{"java/io/PrintStream", "java/lang/StringBuilder", "java/lang/StringBuilder", "java/lang/String"});
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("  FableDualAuth tokens: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "hasFableDualAuthTokens", "()Z", false);
        Label hasFableDualAuthLabel = new Label();
        mv.visitJumpInsn(Opcodes.IFEQ, hasFableDualAuthLabel);
        mv.visitLdcInsn("present");
        Label afterFableDualAuthLabel = new Label();
        mv.visitJumpInsn(Opcodes.GOTO, afterFableDualAuthLabel);
        mv.visitLabel(hasFableDualAuthLabel);
        mv.visitFrame(Opcodes.F_FULL, 0, new Object[]{}, 3,
            new Object[]{"java/io/PrintStream", "java/lang/StringBuilder", "java/lang/StringBuilder"});
        mv.visitLdcInsn("missing");
        mv.visitLabel(afterFableDualAuthLabel);
        mv.visitFrame(Opcodes.F_FULL, 0, new Object[]{}, 4,
            new Object[]{"java/io/PrintStream", "java/lang/StringBuilder", "java/lang/StringBuilder", "java/lang/String"});
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(4, 0);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
            "logCurrentTokens", "()V", null, null);
        mv.visitCode();
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/StringBuilder");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("[DualAuth] Current tokens - Official: ");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "hasOfficialTokens", "()Z", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Z)Ljava/lang/StringBuilder;", false);
        mv.visitLdcInsn(", FableDualAuth: ");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "hasFableDualAuthTokens", "()Z", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Z)Ljava/lang/StringBuilder;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false);
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(4, 0);
        mv.visitEnd();

        mv = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        mv.visitCode();
        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] DualServerTokenManager static init - starting synchronous FableDualAuth token fetch");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitMethodInsn(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "ensureFableDualAuthTokens", "()V", false);
        
        mv.visitFieldInsn(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;");
        mv.visitLdcInsn("[DualAuth] FableDualAuth token fetch completed during static initialization");
        mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false);

        mv.visitInsn(Opcodes.RETURN);
        mv.visitMaxs(1, 0);
        mv.visitEnd();

        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] patchJWTValidator(byte[] classBytes) {
        try {
            ClassReader reader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            reader.accept(classNode, 0);

            boolean modified = false;

            for (MethodNode method : classNode.methods) {
                if (method.instructions == null) continue;

                if (method.name.equals("validateToken") ||
                    method.name.equals("validateIdentityToken") ||
                    method.name.equals("validateSessionToken")) {

                    if (patchIssuerValidation(method)) {
                        modified = true;
                        patchedMethods.add("JWTValidator." + method.name);
                        System.out.println("  [JWTValidator] Patched issuer validation in " + method.name + "()");
                    }
                }

                if (method.name.equals("fetchJwksFromService")) {
                    if (patchFetchJwksFromService(method)) {
                        modified = true;
                        patchedMethods.add("JWTValidator.fetchJwksFromService");
                        System.out.println("  [JWTValidator] Patched fetchJwksFromService() to use DualJwksFetcher");
                    }
                }
            }

            if (modified) {
                ClassWriter writer = new SafeClassWriter(reader, ClassWriter.COMPUTE_FRAMES);
                classNode.accept(writer);
                return writer.toByteArray();
            }

        } catch (Exception e) {
            System.out.println("  Error patching JWTValidator: " + e.getMessage());
            if (verbose) e.printStackTrace();
        }

        return null;
    }

    private static boolean patchIssuerValidation(MethodNode method) {
        InsnList insns = method.instructions;
        boolean patched = false;

        for (AbstractInsnNode insn : insns.toArray()) {
            if (insn.getOpcode() == Opcodes.INVOKEVIRTUAL) {
                MethodInsnNode mi = (MethodInsnNode) insn;
                if (mi.name.equals("equals") && mi.owner.equals("java/lang/String")) {
                    if (isIssuerComparison(insns, insns.indexOf(insn))) {
                        InsnList replacement = new InsnList();
                        replacement.add(new InsnNode(Opcodes.SWAP));
                        replacement.add(new InsnNode(Opcodes.POP));
                        replacement.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                            HELPER_CLASS, "isValidIssuer", "(Ljava/lang/String;)Z", false));
                        insns.insert(insn, replacement);
                        insns.remove(insn);
                        patched = true;
                        patchCount++;
                    }
                }
            }
        }

        return patched;
    }

    /**
     * Check if a String.equals call is comparing issuers
     */
    private static boolean isIssuerComparison(InsnList insns, int idx) {
        // Look for expectedIssuer field access nearby
        int start = Math.max(0, idx - 10);
        for (int i = start; i < idx; i++) {
            AbstractInsnNode insn = insns.get(i);
            if (insn.getOpcode() == Opcodes.GETFIELD) {
                FieldInsnNode fi = (FieldInsnNode) insn;
                if (fi.name.equals("expectedIssuer") || fi.name.equals("issuer")) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Patch fetchJwksFromService to use DualJwksFetcher for merged JWKS
     *
     * Original method calls sessionServiceClient.getJwks() which fetches from one URL.
     * We'll replace the entire method to call our dual fetcher.
     *
     * IMPORTANT: We replace the entire method body to avoid stack frame issues.
     * The method signature is: JWKSet fetchJwksFromService()
     *
     * New logic:
     * 1. Call DualJwksFetcher.fetchMergedJwksJson() to get merged JSON
     * 2. Parse into JwksResponse using existing codec
     * 3. Convert JwksResponse to JWKSet using existing conversion logic
     * 4. Return the JWKSet (or cached value on failure)
     */
    private static boolean patchFetchJwksFromService(MethodNode method) {
        method.instructions.clear();

        method.tryCatchBlocks.clear();

        InsnList code = new InsnList();

        code.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        code.add(new LdcInsnNode("[DualAuth] fetchJwksFromService() called - using dual JWKS fetcher"));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            JWKS_FETCHER_CLASS, "fetchMergedJwksJson", "()Ljava/lang/String;", false));
        code.add(new VarInsnNode(Opcodes.ASTORE, 1));

        code.add(new VarInsnNode(Opcodes.ALOAD, 1));
        LabelNode notNull = new LabelNode();
        code.add(new JumpInsnNode(Opcodes.IFNONNULL, notNull));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        code.add(new LdcInsnNode("[DualAuth] Merged JWKS is null, returning cached value"));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));
        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETFIELD, JWT_VALIDATOR_CLASS, "cachedJwkSet", "Lcom/nimbusds/jose/jwk/JWKSet;"));
        code.add(new InsnNode(Opcodes.ARETURN));

        code.add(notNull);
        code.add(new FrameNode(Opcodes.F_APPEND, 1, new Object[]{"java/lang/String"}, 0, null));

        // JwksResponse jwks = JwksResponse.CODEC.decodeJson(new RawJsonReader(mergedJson.toCharArray()), EmptyExtraInfo.EMPTY);
        code.add(new FieldInsnNode(Opcodes.GETSTATIC,
            "com/hypixel/hytale/server/core/auth/SessionServiceClient$JwksResponse", "CODEC",
            "Lcom/hypixel/hytale/codec/builder/BuilderCodec;"));
        code.add(new TypeInsnNode(Opcodes.NEW, "com/hypixel/hytale/codec/util/RawJsonReader"));
        code.add(new InsnNode(Opcodes.DUP));
        code.add(new VarInsnNode(Opcodes.ALOAD, 1));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String", "toCharArray", "()[C", false));
        code.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "com/hypixel/hytale/codec/util/RawJsonReader", "<init>", "([C)V", false));
        code.add(new FieldInsnNode(Opcodes.GETSTATIC,
            "com/hypixel/hytale/codec/EmptyExtraInfo", "EMPTY", "Lcom/hypixel/hytale/codec/EmptyExtraInfo;"));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
            "com/hypixel/hytale/codec/builder/BuilderCodec", "decodeJson",
            "(Lcom/hypixel/hytale/codec/util/RawJsonReader;Lcom/hypixel/hytale/codec/ExtraInfo;)Ljava/lang/Object;", false));
        code.add(new TypeInsnNode(Opcodes.CHECKCAST, "com/hypixel/hytale/server/core/auth/SessionServiceClient$JwksResponse"));
        code.add(new VarInsnNode(Opcodes.ASTORE, 2));

        // if (jwksResponse == null || jwksResponse.keys == null || jwksResponse.keys.length == 0) return this.cachedJwkSet;
        code.add(new VarInsnNode(Opcodes.ALOAD, 2));
        LabelNode jwksNotNull = new LabelNode();
        code.add(new JumpInsnNode(Opcodes.IFNONNULL, jwksNotNull));
        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETFIELD, JWT_VALIDATOR_CLASS, "cachedJwkSet", "Lcom/nimbusds/jose/jwk/JWKSet;"));
        code.add(new InsnNode(Opcodes.ARETURN));

        code.add(jwksNotNull);
        code.add(new FrameNode(Opcodes.F_APPEND, 1, new Object[]{"com/hypixel/hytale/server/core/auth/SessionServiceClient$JwksResponse"}, 0, null));

        code.add(new VarInsnNode(Opcodes.ALOAD, 2));
        code.add(new FieldInsnNode(Opcodes.GETFIELD,
            "com/hypixel/hytale/server/core/auth/SessionServiceClient$JwksResponse", "keys",
            "[Lcom/hypixel/hytale/server/core/auth/SessionServiceClient$JwkKey;"));
        LabelNode keysNotNull = new LabelNode();
        code.add(new JumpInsnNode(Opcodes.IFNONNULL, keysNotNull));
        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETFIELD, JWT_VALIDATOR_CLASS, "cachedJwkSet", "Lcom/nimbusds/jose/jwk/JWKSet;"));
        code.add(new InsnNode(Opcodes.ARETURN));

        code.add(keysNotNull);
        code.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));

        code.add(new VarInsnNode(Opcodes.ALOAD, 2));
        code.add(new FieldInsnNode(Opcodes.GETFIELD,
            "com/hypixel/hytale/server/core/auth/SessionServiceClient$JwksResponse", "keys",
            "[Lcom/hypixel/hytale/server/core/auth/SessionServiceClient$JwkKey;"));
        code.add(new InsnNode(Opcodes.ARRAYLENGTH));
        LabelNode keysNotEmpty = new LabelNode();
        code.add(new JumpInsnNode(Opcodes.IFGT, keysNotEmpty));
        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETFIELD, JWT_VALIDATOR_CLASS, "cachedJwkSet", "Lcom/nimbusds/jose/jwk/JWKSet;"));
        code.add(new InsnNode(Opcodes.ARETURN));

        code.add(keysNotEmpty);
        code.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));

        code.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        code.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        code.add(new InsnNode(Opcodes.DUP));
        code.add(new LdcInsnNode("[DualAuth] Got merged JWKS with "));
        code.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false));
        code.add(new VarInsnNode(Opcodes.ALOAD, 2));
        code.add(new FieldInsnNode(Opcodes.GETFIELD,
            "com/hypixel/hytale/server/core/auth/SessionServiceClient$JwksResponse", "keys",
            "[Lcom/hypixel/hytale/server/core/auth/SessionServiceClient$JwkKey;"));
        code.add(new InsnNode(Opcodes.ARRAYLENGTH));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(I)Ljava/lang/StringBuilder;", false));
        code.add(new LdcInsnNode(" keys"));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        code.add(new TypeInsnNode(Opcodes.NEW, "java/util/ArrayList"));
        code.add(new InsnNode(Opcodes.DUP));
        code.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/util/ArrayList", "<init>", "()V", false));
        code.add(new VarInsnNode(Opcodes.ASTORE, 3));

        code.add(new VarInsnNode(Opcodes.ALOAD, 2));
        code.add(new FieldInsnNode(Opcodes.GETFIELD,
            "com/hypixel/hytale/server/core/auth/SessionServiceClient$JwksResponse", "keys",
            "[Lcom/hypixel/hytale/server/core/auth/SessionServiceClient$JwkKey;"));
        code.add(new VarInsnNode(Opcodes.ASTORE, 4));

        code.add(new VarInsnNode(Opcodes.ALOAD, 4));
        code.add(new InsnNode(Opcodes.ARRAYLENGTH));
        code.add(new VarInsnNode(Opcodes.ISTORE, 5));

        code.add(new InsnNode(Opcodes.ICONST_0));
        code.add(new VarInsnNode(Opcodes.ISTORE, 6));

        LabelNode loopStart = new LabelNode();
        LabelNode loopEnd = new LabelNode();
        code.add(loopStart);
        code.add(new FrameNode(Opcodes.F_APPEND, 4,
            new Object[]{"java/util/ArrayList", "[Lcom/hypixel/hytale/server/core/auth/SessionServiceClient$JwkKey;", Opcodes.INTEGER, Opcodes.INTEGER},
            0, null));

        code.add(new VarInsnNode(Opcodes.ILOAD, 6));
        code.add(new VarInsnNode(Opcodes.ILOAD, 5));
        code.add(new JumpInsnNode(Opcodes.IF_ICMPGE, loopEnd));

        code.add(new VarInsnNode(Opcodes.ALOAD, 4));
        code.add(new VarInsnNode(Opcodes.ILOAD, 6));
        code.add(new InsnNode(Opcodes.AALOAD));
        code.add(new VarInsnNode(Opcodes.ASTORE, 7));

        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new VarInsnNode(Opcodes.ALOAD, 7));
        code.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, JWT_VALIDATOR_CLASS, "convertToJWK",
            "(Lcom/hypixel/hytale/server/core/auth/SessionServiceClient$JwkKey;)Lcom/nimbusds/jose/jwk/JWK;", false));
        code.add(new VarInsnNode(Opcodes.ASTORE, 8));

        code.add(new VarInsnNode(Opcodes.ALOAD, 8));
        LabelNode skipAdd = new LabelNode();
        code.add(new JumpInsnNode(Opcodes.IFNULL, skipAdd));
        code.add(new VarInsnNode(Opcodes.ALOAD, 3));
        code.add(new VarInsnNode(Opcodes.ALOAD, 8));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/util/ArrayList", "add", "(Ljava/lang/Object;)Z", false));
        code.add(new InsnNode(Opcodes.POP));

        code.add(skipAdd);
        code.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));

        code.add(new IincInsnNode(6, 1));
        code.add(new JumpInsnNode(Opcodes.GOTO, loopStart));

        code.add(loopEnd);
        code.add(new FrameNode(Opcodes.F_CHOP, 2, null, 0, null));

        code.add(new VarInsnNode(Opcodes.ALOAD, 3));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/util/ArrayList", "isEmpty", "()Z", false));
        LabelNode listNotEmpty = new LabelNode();
        code.add(new JumpInsnNode(Opcodes.IFEQ, listNotEmpty));
        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new FieldInsnNode(Opcodes.GETFIELD, JWT_VALIDATOR_CLASS, "cachedJwkSet", "Lcom/nimbusds/jose/jwk/JWKSet;"));
        code.add(new InsnNode(Opcodes.ARETURN));

        code.add(listNotEmpty);
        code.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));

        code.add(new TypeInsnNode(Opcodes.NEW, "com/nimbusds/jose/jwk/JWKSet"));
        code.add(new InsnNode(Opcodes.DUP));
        code.add(new VarInsnNode(Opcodes.ALOAD, 3));
        code.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "com/nimbusds/jose/jwk/JWKSet", "<init>", "(Ljava/util/List;)V", false));
        code.add(new VarInsnNode(Opcodes.ASTORE, 4));

        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new VarInsnNode(Opcodes.ALOAD, 4));
        code.add(new FieldInsnNode(Opcodes.PUTFIELD, JWT_VALIDATOR_CLASS, "cachedJwkSet", "Lcom/nimbusds/jose/jwk/JWKSet;"));

        code.add(new VarInsnNode(Opcodes.ALOAD, 0));
        code.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/time/Instant", "now", "()Ljava/time/Instant;", false));
        code.add(new FieldInsnNode(Opcodes.PUTFIELD, JWT_VALIDATOR_CLASS, "lastJwksRefresh", "Ljava/time/Instant;"));

        code.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        code.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        code.add(new InsnNode(Opcodes.DUP));
        code.add(new LdcInsnNode("[DualAuth] JWKSet created with "));
        code.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false));
        code.add(new VarInsnNode(Opcodes.ALOAD, 3));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/util/ArrayList", "size", "()I", false));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(I)Ljava/lang/StringBuilder;", false));
        code.add(new LdcInsnNode(" JWK keys from dual backends"));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false));
        code.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        code.add(new VarInsnNode(Opcodes.ALOAD, 4));
        code.add(new InsnNode(Opcodes.ARETURN));

        method.instructions = code;
        method.maxStack = 6;
        method.maxLocals = 9;

        patchCount++;
        return true;
    }

    private static byte[] patchHandshakeHandler(byte[] classBytes) {
        try {
            ClassReader reader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            reader.accept(classNode, 0);

            boolean modified = false;

            for (MethodNode method : classNode.methods) {
                if (method.instructions == null) continue;

                if (method.name.contains("Auth") || 
                    method.name.contains("Token") || 
                    method.name.contains("Session") ||
                    method.name.contains("validate") ||
                    method.name.contains("request")) {
                    
                    if (patchHandshakeHandlerMethod(method)) {
                        modified = true;
                        patchedMethods.add("HandshakeHandler." + method.name);
                        System.out.println("  [HandshakeHandler] Patched " + method.name + "() to use dual token manager");
                    }
                }

                if (patchUrlReferences(method, "HandshakeHandler")) {
                    modified = true;
                }
            }

            if (modified) {
                ClassWriter writer = new SafeClassWriter(reader, ClassWriter.COMPUTE_FRAMES);
                classNode.accept(writer);
                return writer.toByteArray();
            }

        } catch (Exception e) {
            System.out.println("  Error patching HandshakeHandler: " + e.getMessage());
            if (verbose) e.printStackTrace();
        }

        return null;
    }

    private static boolean patchHandshakeHandlerMethod(MethodNode method) {
        InsnList insns = method.instructions;
        boolean patched = false;

        for (AbstractInsnNode insn : insns.toArray()) {
            if (insn.getOpcode() == Opcodes.GETFIELD) {
                FieldInsnNode fi = (FieldInsnNode) insn;
                if (fi.name.contains("Session") && fi.name.contains("Token")) {
                    InsnList replacement = new InsnList();
                    
                    replacement.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
                    replacement.add(new LdcInsnNode("[DualAuth] HandshakeHandler - replacing session token access with DualServerTokenManager"));
                    replacement.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));
                    
                    // Get issuer from context instead of passing null
                    replacement.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                        CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false));
                    replacement.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                        TOKEN_MANAGER_CLASS, "getSessionTokenForIssuer", "(Ljava/lang/String;)Ljava/lang/String;", false));
                    
                    insns.insert(insn, replacement);
                    insns.remove(insn);
                    patched = true;
                    patchCount++;
                }
            }
            
            else if (insn.getOpcode() == Opcodes.INVOKEVIRTUAL) {
                MethodInsnNode mi = (MethodInsnNode) insn;
                if (mi.owner.equals(SERVER_AUTH_MANAGER_CLASS) && mi.desc.endsWith("Ljava/lang/String;")) {
                    InsnList wrap = new InsnList();
                    wrap.add(new InsnNode(Opcodes.DUP));
                    LabelNode valid = new LabelNode();
                    wrap.add(new JumpInsnNode(Opcodes.IFNONNULL, valid));
                    wrap.add(new InsnNode(Opcodes.POP));
                    wrap.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                        CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false));
                    wrap.add(new MethodInsnNode(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "getSessionTokenForIssuer", "(Ljava/lang/String;)Ljava/lang/String;", false));
                    wrap.add(valid);
                    method.instructions.insert(insn, wrap);
                    patched = true;
                    patchCount++;
                }
            }
            
            if (insn.getOpcode() == Opcodes.LDC) {
                LdcInsnNode ldc = (LdcInsnNode) insn;
                if (ldc.cst instanceof String) {
                    String str = (String) ldc.cst;
                    if (str.contains("sessions.hytale.com") || str.contains("hytale.com")) {
                        InsnList replacement = new InsnList();
                        
                        replacement.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                            HELPER_CLASS, "getSessionUrl", "()Ljava/lang/String;", false));
                        
                        insns.insert(insn, replacement);
                        insns.remove(insn);
                        patched = true;
                        patchCount++;
                    }
                }
            }
        }

        return patched;
    }

    /**
     * Patch SessionServiceClient constructor to use dynamic URL instead of hardcoded URL
     */
    private static boolean patchSessionServiceClientConstructor(MethodNode method) {
        InsnList insns = method.instructions;
        boolean patched = false;

        // Look for pattern: this.sessionServiceUrl = "https:
        for (AbstractInsnNode insn : insns.toArray()) {
            if (insn.getOpcode() == Opcodes.LDC) {
                LdcInsnNode ldc = (LdcInsnNode) insn;
                if (ldc.cst instanceof String) {
                    String str = (String) ldc.cst;
                    if (str.equals(OFFICIAL_SESSION_URL) || str.equals("https://sessions.hytale.com")) {
                        
                        InsnList replacement = new InsnList();
                        
                        
                        replacement.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
                        replacement.add(new LdcInsnNode("[DualAuth] SessionServiceClient constructor - replacing hardcoded URL with dynamic URL"));
                        replacement.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));
                        
                        
                        replacement.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                            HELPER_CLASS, "getSessionUrl", "()Ljava/lang/String;", false));
                        
                        
                        
                        AbstractInsnNode putFieldInsn = findNextInstruction(insn, Opcodes.PUTFIELD);
                        if (putFieldInsn != null) {
                            FieldInsnNode fi = (FieldInsnNode) putFieldInsn;
                            if (fi.name.equals("sessionServiceUrl")) {
                                insns.insert(insn, replacement);
                                insns.remove(insn);
                                patched = true;
                                patchCount++;
                            }
                        }
                    }
                }
            }
        }

        return patched;
    }

    
    private static AbstractInsnNode findNextInstruction(AbstractInsnNode start, int opcode) {
        AbstractInsnNode insn = start.getNext();
        while (insn != null) {
            if (insn.getOpcode() == opcode) {
                return insn;
            }
            insn = insn.getNext();
        }
        return null;
    }

    
    private static byte[] patchSessionServiceClient(byte[] classBytes) {
        try {
            ClassReader reader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            reader.accept(classNode, 0);

            boolean modified = false;

            for (MethodNode method : classNode.methods) {
                if (method.instructions == null) continue;

                
                if (method.name.equals("<init>")) {
                    if (patchSessionServiceClientConstructor(method)) {
                        modified = true;
                        patchedMethods.add("SessionServiceClient.<init>");
                        System.out.println("  [SessionServiceClient] Patched constructor to use dynamic URL");
                    }
                }

                
                
                
                if (method.name.startsWith("lambda$requestAuthorizationGrantAsync")) {
                    System.out.println("  [SessionServiceClient] Found lambda: " + method.name + method.desc);

                    
                    
                    
                    int identityTokenIndex = findIdentityTokenParam(method);
                    if (identityTokenIndex >= 0) {
                        if (injectContextSetupInLambda(method, identityTokenIndex)) {
                            modified = true;
                            patchedMethods.add("SessionServiceClient." + method.name);
                            System.out.println("  [SessionServiceClient] Injected context setup in " + method.name + "() (token at index " + identityTokenIndex + ")");
                        }
                    }
                }

                
                
                if (method.name.startsWith("lambda$exchangeAuthGrantForTokenAsync")) {
                    System.out.println("  [SessionServiceClient] Found lambda: " + method.name + method.desc);

                    
                    int authGrantIndex = findIdentityTokenParam(method);
                    if (authGrantIndex >= 0) {
                        if (injectContextSetupInLambda(method, authGrantIndex)) {
                            modified = true;
                            patchedMethods.add("SessionServiceClient." + method.name);
                            System.out.println("  [SessionServiceClient] Injected context setup in " + method.name + "() (token at index " + authGrantIndex + ")");
                        }
                    }
                }

                
                
                
                if (method.name.startsWith("lambda$refreshSessionAsync")) {
                    System.out.println("  [SessionServiceClient] Found lambda: " + method.name + method.desc);

                    
                    int sessionTokenIndex = findIdentityTokenParam(method);
                    if (sessionTokenIndex >= 0) {
                        if (injectRefreshContextSetup(method, sessionTokenIndex)) {
                            modified = true;
                            patchedMethods.add("SessionServiceClient." + method.name);
                            System.out.println("  [SessionServiceClient] Injected refresh context setup in " + method.name + "() (token at index " + sessionTokenIndex + ")");
                        }
                    }
                }

                
                if (patchUrlReferences(method, "SessionServiceClient")) {
                    modified = true;
                }
            }

            if (modified) {
                
                ClassWriter writer = new SafeClassWriter(reader, ClassWriter.COMPUTE_FRAMES);
                classNode.accept(writer);
                return writer.toByteArray();
            }

        } catch (Exception e) {
            System.out.println("  Error patching SessionServiceClient: " + e.getMessage());
            if (verbose) e.printStackTrace();
        }

        return null;
    }

    
    private static byte[] patchAuthGrant(byte[] classBytes) {
        try {
            ClassReader reader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            reader.accept(classNode, 0);

            boolean modified = false;

            for (MethodNode method : classNode.methods) {
                if (method.instructions == null) continue;

                
                if (method.name.equals("serialize") && method.desc.equals("(Lio/netty/buffer/ByteBuf;)V")) {
                    if (injectServerIdentityNullifier(method)) {
                        modified = true;
                        patchedMethods.add("AuthGrant.serialize");
                        System.out.println("  [AuthGrant] Patched serialize() to suppress serverIdentityToken for FableDualAuth");
                    }
                }
            }

            if (modified) {
                ClassWriter writer = new SafeClassWriter(reader, ClassWriter.COMPUTE_FRAMES);
                classNode.accept(writer);
                return writer.toByteArray();
            }

        } catch (Exception e) {
            System.out.println("  Error patching AuthGrant: " + e.getMessage());
            if (verbose) e.printStackTrace();
        }

        return null;
    }

    
    private static byte[] patchServerAuthManager(byte[] classBytes) {
        try {
            ClassReader reader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            reader.accept(classNode, 0);

            boolean modified = false;

            for (MethodNode method : classNode.methods) {
                if (method.instructions == null) continue;

                
                if (method.name.equals("initialize") && method.desc.equals("()V")) {
                    if (injectFableDualAuthTokenFetch(method)) {
                        modified = true;
                        patchedMethods.add("ServerAuthManager.initialize");
                        System.out.println("  [ServerAuthManager] Patched initialize() to log token status");
                    }
                }

                
                
                if (method.name.equals("createGameSessionFromOAuth")) {
                    if (injectOfficialTokenStorage(method)) {
                        modified = true;
                        patchedMethods.add("ServerAuthManager.createGameSessionFromOAuth");
                        System.out.println("  [ServerAuthManager] Patched createGameSessionFromOAuth() to store official tokens");
                    }
                }

                
                if (method.desc.endsWith("Ljava/lang/String;")) {
                    if (patchGetterMethod(method)) {
                        modified = true;
                        System.out.println("  [ServerAuthManager] Patched getter: " + method.name);
                    }
                }
            }

            if (modified) {
                ClassWriter writer = new SafeClassWriter(reader, ClassWriter.COMPUTE_FRAMES);
                classNode.accept(writer);
                return writer.toByteArray();
            }

        } catch (Exception e) {
            System.out.println("  Error patching ServerAuthManager: " + e.getMessage());
            if (verbose) e.printStackTrace();
        }

        return null;
    }

    
    private static boolean injectFableDualAuthTokenFetch(MethodNode method) {
        InsnList injection = new InsnList();

        
        injection.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        injection.add(new LdcInsnNode("[DualAuth] ServerAuthManager.initialize() - checking token status..."));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            TOKEN_MANAGER_CLASS, "logCurrentTokens", "()V", false));

        
        AbstractInsnNode firstInsn = method.instructions.getFirst();
        while (firstInsn != null && firstInsn.getOpcode() == -1) {
            firstInsn = firstInsn.getNext();
        }

        if (firstInsn != null) {
            method.instructions.insertBefore(firstInsn, injection);
            patchCount++;
            return true;
        }

        return false;
    }

    
    private static boolean injectOfficialTokenStorage(MethodNode method) {
        
        

        InsnList injection = new InsnList();

        
        injection.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        injection.add(new LdcInsnNode("[DualAuth] Storing official tokens from /auth login..."));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        
        
        injection.add(new VarInsnNode(Opcodes.ALOAD, 0)); 
        injection.add(new FieldInsnNode(Opcodes.GETFIELD, SERVER_AUTH_MANAGER_CLASS, "gameSession",
            "Ljava/util/concurrent/atomic/AtomicReference;"));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/util/concurrent/atomic/AtomicReference",
            "get", "()Ljava/lang/Object;", false));
        injection.add(new TypeInsnNode(Opcodes.CHECKCAST,
            "com/hypixel/hytale/server/core/auth/SessionServiceClient$GameSessionResponse"));
        injection.add(new VarInsnNode(Opcodes.ASTORE, 10)); 

        
        injection.add(new VarInsnNode(Opcodes.ALOAD, 10));
        LabelNode skipStorage = new LabelNode();
        injection.add(new JumpInsnNode(Opcodes.IFNULL, skipStorage));

        
        injection.add(new VarInsnNode(Opcodes.ALOAD, 10));
        injection.add(new FieldInsnNode(Opcodes.GETFIELD,
            "com/hypixel/hytale/server/core/auth/SessionServiceClient$GameSessionResponse",
            "sessionToken", "Ljava/lang/String;"));
        injection.add(new VarInsnNode(Opcodes.ALOAD, 10));
        injection.add(new FieldInsnNode(Opcodes.GETFIELD,
            "com/hypixel/hytale/server/core/auth/SessionServiceClient$GameSessionResponse",
            "identityToken", "Ljava/lang/String;"));
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            TOKEN_MANAGER_CLASS, "setOfficialTokens", "(Ljava/lang/String;Ljava/lang/String;)V", false));

        injection.add(skipStorage);
        injection.add(new FrameNode(Opcodes.F_SAME, 0, null, 0, null));

        
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn.getOpcode() == Opcodes.IRETURN || insn.getOpcode() == Opcodes.ARETURN) {
                method.instructions.insertBefore(insn, injection);
                patchCount++;
                return true;
            }
        }

        return false;
    }

    
    private static boolean patchGetterMethod(MethodNode method) {
        boolean isSessionGetter = false;
        boolean isIdentityGetter = false;

        for (AbstractInsnNode insn : method.instructions) {
            if (insn.getOpcode() == Opcodes.GETFIELD) {
                FieldInsnNode fn = (FieldInsnNode) insn;
                if (fn.owner.equals("com/hypixel/hytale/server/core/auth/SessionServiceClient$GameSessionResponse")) {
                    if (fn.name.equals("sessionToken")) isSessionGetter = true;
                    if (fn.name.equals("identityToken")) isIdentityGetter = true;
                }
            }
        }

        if (!isSessionGetter && !isIdentityGetter) return false;

        
        
        InsnList inject = new InsnList();
        inject.add(new InsnNode(Opcodes.DUP)); 
        LabelNode notNull = new LabelNode();
        inject.add(new JumpInsnNode(Opcodes.IFNONNULL, notNull));
        
        inject.add(new InsnNode(Opcodes.POP)); 
        // Get issuer from context instead of passing null
        inject.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false));
        if (isSessionGetter) {
            inject.add(new MethodInsnNode(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "getSessionTokenForIssuer", "(Ljava/lang/String;)Ljava/lang/String;", false));
        } else {
            inject.add(new MethodInsnNode(Opcodes.INVOKESTATIC, TOKEN_MANAGER_CLASS, "getIdentityTokenForIssuer", "(Ljava/lang/String;)Ljava/lang/String;", false));
        }
        
        inject.add(notNull);
        
        
        AbstractInsnNode target = null;
        for (AbstractInsnNode insn : method.instructions) {
            if (insn.getOpcode() == Opcodes.ARETURN) {
                target = insn;
                break;
            }
        }
        
        if (target != null) {
            method.instructions.insertBefore(target, inject);
            return true;
        }
        return false;
    }

    
    private static boolean injectServerIdentityNullifier(MethodNode method) {
        InsnList injection = new InsnList();

        
        
        injection.add(new VarInsnNode(Opcodes.ALOAD, 0)); 
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            HELPER_CLASS, "maybeReplaceServerIdentity",
            "(L" + AUTH_GRANT_CLASS + ";)V", false));

        
        AbstractInsnNode firstInsn = method.instructions.getFirst();
        while (firstInsn != null && firstInsn.getOpcode() == -1) {
            firstInsn = firstInsn.getNext();
        }

        if (firstInsn != null) {
            method.instructions.insertBefore(firstInsn, injection);
            patchCount++;
            return true;
        }

        return false;
    }

    
    private static int findIdentityTokenParam(MethodNode method) {
        
        String desc = method.desc;

        
        
        

        
        int idx = 0;
        int paramIndex = 0;
        boolean inClass = false;

        if (desc.startsWith("(")) {
            idx = 1;
        }

        while (idx < desc.length() && desc.charAt(idx) != ')') {
            char c = desc.charAt(idx);
            if (c == 'L') {
                
                int end = desc.indexOf(';', idx);
                String type = desc.substring(idx + 1, end);
                if (type.equals("java/lang/String") && paramIndex > 0) {
                    
                    return paramIndex;
                }
                idx = end + 1;
                paramIndex++;
            } else if (c == '[') {
                
                idx++;
            } else {
                
                idx++;
                paramIndex++;
            }
        }

        
        return 1;
    }

    
    private static boolean injectContextSetupInLambda(MethodNode method, int identityTokenIndex) {
        InsnList injection = new InsnList();

        
        injection.add(new VarInsnNode(Opcodes.ALOAD, identityTokenIndex));
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            HELPER_CLASS, "extractIssuerFromToken", "(Ljava/lang/String;)Ljava/lang/String;", false));

        
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            CONTEXT_CLASS, "setIssuer", "(Ljava/lang/String;)V", false));

        
        injection.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        injection.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        injection.add(new InsnNode(Opcodes.DUP));
        injection.add(new LdcInsnNode("[DualAuth] Lambda: issuer from token: "));
        injection.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        
        AbstractInsnNode firstInsn = method.instructions.getFirst();
        while (firstInsn != null && firstInsn.getOpcode() == -1) {
            firstInsn = firstInsn.getNext();
        }

        if (firstInsn != null) {
            method.instructions.insertBefore(firstInsn, injection);
            patchCount++;
            return true;
        }

        return false;
    }

    
    private static boolean injectRefreshContextSetup(MethodNode method, int sessionTokenIndex) {
        InsnList injection = new InsnList();

        
        injection.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        injection.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        injection.add(new InsnNode(Opcodes.DUP));
        injection.add(new LdcInsnNode("[DualAuth] refreshSessionAsync lambda - sessionToken at index " + sessionTokenIndex));
        injection.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        
        
        injection.add(new VarInsnNode(Opcodes.ALOAD, sessionTokenIndex));
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            HELPER_CLASS, "extractIssuerFromToken", "(Ljava/lang/String;)Ljava/lang/String;", false));

        
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            CONTEXT_CLASS, "setIssuer", "(Ljava/lang/String;)V", false));

        
        injection.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        injection.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        injection.add(new InsnNode(Opcodes.DUP));
        injection.add(new LdcInsnNode("[DualAuth] Refresh token issuer: "));
        injection.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        
        AbstractInsnNode firstInsn = method.instructions.getFirst();
        while (firstInsn != null && firstInsn.getOpcode() == -1) {
            firstInsn = firstInsn.getNext();
        }

        if (firstInsn != null) {
            method.instructions.insertBefore(firstInsn, injection);
            patchCount++;
            return true;
        }

        return false;
    }

    
    private static boolean patchAuthGrantMethod(MethodNode method, int tokenArgIndex) {
        InsnList injection = new InsnList();

        
        injection.add(new VarInsnNode(Opcodes.ALOAD, tokenArgIndex));
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            HELPER_CLASS, "extractIssuerFromToken", "(Ljava/lang/String;)Ljava/lang/String;", false));

        
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
            CONTEXT_CLASS, "setIssuer", "(Ljava/lang/String;)V", false));

        
        injection.add(new FieldInsnNode(Opcodes.GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
        injection.add(new TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"));
        injection.add(new InsnNode(Opcodes.DUP));
        injection.add(new LdcInsnNode("[DualAuth] Auth request, issuer from token: "));
        injection.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKESTATIC, CONTEXT_CLASS, "getIssuer", "()Ljava/lang/String;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false));
        injection.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));

        
        AbstractInsnNode firstInsn = method.instructions.getFirst();
        while (firstInsn != null && firstInsn.getOpcode() == -1) {
            firstInsn = firstInsn.getNext();
        }

        if (firstInsn != null) {
            method.instructions.insertBefore(firstInsn, injection);
            patchCount++;
            return true;
        }

        return false;
    }

    
    private static boolean patchUrlReferences(MethodNode method, String className) {
        InsnList insns = method.instructions;
        boolean patched = false;

        for (AbstractInsnNode insn : insns.toArray()) {
            
            
            
            if (insn.getOpcode() == Opcodes.GETFIELD) {
                FieldInsnNode fi = (FieldInsnNode) insn;
                if (fi.name.equals("sessionServiceUrl") && fi.desc.equals("Ljava/lang/String;")) {
                    
                    
                    
                    
                    

                    
                    AbstractInsnNode prev = insn.getPrevious();
                    while (prev != null && prev.getOpcode() == -1) {
                        prev = prev.getPrevious(); 
                    }

                    
                    InsnList replacement = new InsnList();
                    replacement.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                        HELPER_CLASS, "getSessionUrl", "()Ljava/lang/String;", false));

                    insns.insert(insn, replacement);
                    insns.remove(insn);

                    
                    if (prev != null && prev.getOpcode() == Opcodes.ALOAD) {
                        VarInsnNode aload = (VarInsnNode) prev;
                        if (aload.var == 0) {
                            insns.remove(prev);
                        }
                    }

                    patched = true;
                    patchCount++;
                    System.out.println("  [" + className + "] Replaced GETFIELD sessionServiceUrl in " + method.name + "() -> DualAuthHelper.getSessionUrl()");
                }
            }
            else if (insn.getOpcode() == Opcodes.LDC) {
                LdcInsnNode ldc = (LdcInsnNode) insn;
                if (ldc.cst instanceof String) {
                    String str = (String) ldc.cst;

                    
                    if (str.contains("oauth.accounts") || str.contains("accounts.hytale.com") ||
                        str.contains("/consent/") || str.contains("/oauth2/")) {
                        continue;
                    }

                    
                    if (str.equals(OFFICIAL_SESSION_URL)) {
                        InsnList replacement = new InsnList();
                        replacement.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                            HELPER_CLASS, "getSessionUrl", "()Ljava/lang/String;", false));
                        insns.insert(insn, replacement);
                        insns.remove(insn);
                        patched = true;
                        patchCount++;
                        System.out.println("  [" + className + "] Replaced URL in " + method.name + "() -> DualAuthHelper.getSessionUrl()");
                    }
                    
                    else if (str.startsWith(OFFICIAL_SESSION_URL + "/")) {
                        InsnList replacement = new InsnList();
                        replacement.add(new LdcInsnNode(str));
                        replacement.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                            HELPER_CLASS, "resolveUrl", "(Ljava/lang/String;)Ljava/lang/String;", false));
                        insns.insert(insn, replacement);
                        insns.remove(insn);
                        patched = true;
                        patchCount++;
                        String path = str.substring(OFFICIAL_SESSION_URL.length());
                        System.out.println("  [" + className + "] Replaced URL" + path + " in " + method.name + "() -> DualAuthHelper.resolveUrl()");
                    }
                }
            }
        }

        return patched;
    }

    
    private static byte[] patchGenericClass(String name, byte[] classBytes) {
        try {
            ClassReader reader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            reader.accept(classNode, 0);

            boolean modified = false;
            String shortName = name.substring(name.lastIndexOf('/') + 1).replace(".class", "");

            for (MethodNode method : classNode.methods) {
                if (method.instructions == null) continue;

                if (patchUrlReferences(method, shortName)) {
                    modified = true;
                    patchedMethods.add(shortName + "." + method.name);
                }
            }

            if (modified) {
                
                ClassWriter writer = new SafeClassWriter(reader, ClassWriter.COMPUTE_FRAMES);
                classNode.accept(writer);
                return writer.toByteArray();
            }

        } catch (Exception e) {
            System.out.println("  Error patching " + name + ": " + e.getMessage());
            if (verbose) e.printStackTrace();
        }

        return null;
    }

    
    private static boolean isOAuthClass(String className) {
        
        if (className.contains("/oauth/") ||
            className.contains("OAuth") ||
            className.contains("AuthConfig") ||
            className.contains("AuthCredentialStore")) {
            System.out.println("  [SKIP] OAuth class (keeping hytale.com URLs): " + className);
            return true;
        }
        return false;
    }

    
    private static boolean containsString(byte[] classBytes, String search) {
        try {
            ClassReader reader = new ClassReader(classBytes);
            ClassNode classNode = new ClassNode();
            reader.accept(classNode, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);

            for (FieldNode field : classNode.fields) {
                if (field.value instanceof String) {
                    if (((String) field.value).contains(search)) {
                        return true;
                    }
                }
            }

            for (MethodNode method : classNode.methods) {
                if (method.instructions == null) continue;
                for (AbstractInsnNode insn : method.instructions) {
                    if (insn.getOpcode() == Opcodes.LDC) {
                        LdcInsnNode ldc = (LdcInsnNode) insn;
                        if (ldc.cst instanceof String) {
                            if (((String) ldc.cst).contains(search)) {
                                return true;
                            }
                        }
                    }
                }
            }

            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private static void addClassToJar(ZipOutputStream zipOut, String name, byte[] bytes) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        zipOut.putNextEntry(entry);
        zipOut.write(bytes);
        zipOut.closeEntry();
        System.out.println("[OK] Added: " + name);
    }

    private static byte[] readAllBytes(InputStream is) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int len;
        while ((len = is.read(buf)) != -1) {
            baos.write(buf, 0, len);
        }
        return baos.toByteArray();
    }

    private static void copy(InputStream is, OutputStream os) throws IOException {
        byte[] buf = new byte[8192];
        int len;
        while ((len = is.read(buf)) != -1) {
            os.write(buf, 0, len);
        }
    }
}
