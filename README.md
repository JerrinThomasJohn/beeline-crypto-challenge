# Beeline RSA File Challenge

## Requirements

- JDK 17
- Maven
- IntelliJ IDEA or Eclipse (the IDE is optional)

## Run the program

The main class is `com.beeline.challenge.RsaFileChallenge`. Pass the input image path and output directory as arguments:

```text
"input/AMD image file.JPG" "output"
```

Use the exact filename and extension of your original image.

In IntelliJ, set these as the Application run configuration's program arguments. In Eclipse, run the class as a Java Application and enter them under **Run Configurations → Arguments → Program arguments**.

You can also build and run from a terminal in the project root:

```text
mvn clean package
java -cp target/classes com.beeline.challenge.RsaFileChallenge "input/AMD image file.JPG" output
```

## What the program does

1. Generates an RSA public/private key pair with a 2048-bit key.
2. Calculates and prints the original image's SHA-256 hash in hexadecimal.
3. Encrypts and decrypts the image.
4. Compares the original and decrypted bytes and hashes.

The program prints `Verification: PASS` when the decrypted file matches the original.

## Encryption approach

RSA-OAEP with SHA-256 encrypts a randomly generated AES key. AES-256-GCM encrypts and authenticates the image contents. This hybrid approach handles image files larger than RSA can encrypt directly.

## Generated files

The `output` folder contains:

- `public_key.pem`
- `private_key.pem`
- A copy of the original image
- The encrypted `.rsa.enc` file
- The decrypted image

## Private key

The private key is unencrypted. It is excluded from Git by `.gitignore`. Do not publish it in a public repository; send it separately through the recruiter's approved secure channel.