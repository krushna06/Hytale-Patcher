## Requirements

- **Java 21+** (for compilation and execution)
- **ASM 9.7** libraries:
  - `asm-9.7.jar`
  - `asm-tree-9.7.jar`
  - `asm-util-9.7.jar`
  - `asm-commons-9.7.jar`

### Download ASM Libraries

```bash
mkdir -p lib
cd lib
curl -LO https://repo1.maven.org/maven2/org/ow2/asm/asm/9.7/asm-9.7.jar
curl -LO https://repo1.maven.org/maven2/org/ow2/asm/asm-tree/9.7/asm-tree-9.7.jar
curl -LO https://repo1.maven.org/maven2/org/ow2/asm/asm-util/9.7/asm-util-9.7.jar
curl -LO https://repo1.maven.org/maven2/org/ow2/asm/asm-commons/9.7/asm-commons-9.7.jar
```

## Usage

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `HYTALE_AUTH_DOMAIN` | `auth.nostep.xyz` | auth domain (4-16 chars) |

### Command Line

```bash
# Compile (requires ASM libraries in lib/)
javac -cp "lib/*" DualAuthPatcher.java

# Run
java -cp ".;lib/*" DualAuthPatcher HytaleServer.jar HytaleServer-patched.jar

# Or with custom domain
HYTALE_AUTH_DOMAIN=my.server.io java -cp ".:lib/*" DualAuthPatcher input.jar output.jar
```