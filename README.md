# Secure P2P Chat & File Transfer System

**Course:** Computer Network 2025 - Socket Programming Project Phase 2  
**Student ID:** b12902042  
**Name:** 劉上綸

## Project Overview

This project implements a secure, multi-threaded chat application featuring a Client-Server architecture for user discovery and a Peer-to-Peer (P2P) architecture for direct communication.

Key highlights include **End-to-End Encryption (E2EE)** using Diffie-Hellman key exchange and AES encryption, **P2P File Transfer**, and a robust **Thread Pool** server design.

## Features Implemented

### 1. Server-Side
* **Worker Pool Architecture:** Utilizes a Thread Pool model to handle concurrent client connections efficiently without the overhead of `fork()`.
* **Thread Safety:** Global resources (user lists, request tables) are protected using `std::mutex` to prevent race conditions.
* **User Management:** Handles user registration, login (with password verification), logout, and status updates.

### 2. Client-Side
* **P2P Architecture:** Clients communicate directly for chat and file transfer after discovering the peer's IP/Port via the server.
* **End-to-End Encryption:**
    * **Key Exchange:** Uses **Elliptic Curve Diffie-Hellman (ECDH)** (prime256v1) to securely derive a shared secret.
    * **Encryption:** Uses **AES-256-CBC** with OpenSSL to encrypt all chat messages and file contents.
* **File Transfer:** Supports binary-safe P2P file transfer. Large files are chunked, encrypted, and reassembled on the receiving end.
* **Chat Requests:** Implements a handshake mechanism where users must accept (`y/n`) incoming chat requests.

### 3. Robustness & Exception Handling
* **Duplicate Login Prevention:** Detects and rejects login attempts if a username is already active.
* **Input Validation:** Validates ports and sanitizes inputs.
* **IO Safety:** Handles `EINTR` and partial reads/writes using custom IO utilities.

## Directory Structure

```text
.
├── Makefile            # Build script for macOS/Linux
├── README.md           # Project documentation
├── server.cpp          # Server main logic
├── server.hpp          # Server data structures
├── client.cpp          # Client main logic
├── client.hpp          # Client configuration
├── ThreadPool.cpp      # Thread Pool implementation
├── ThreadPool.hpp      # Thread Pool header
├── crypto_util.hpp     # OpenSSL wrappers (AES, ECDH)
├── io_utils.cpp        # Safe IO implementation
├── io_utils.hpp        # Safe IO headers
└── conn_utils.hpp      # Connection helper functions

```

## Compilation Instructions
The project includes a Makefile configured for macOS (Apple Silicon) and generic Linux environments.

1. Generate SSL Certificates
The system requires SSL certificates for the initial client-server connection.

```Bash
make cert
```

2. Build the Project
```Bash
make
```
This will generate two executables: server and client.

3. Clean Build
```Bash
make clean
```
## Usage Guide
### Step 1: Start the Server
You must specify the listening port.

```Bash
./server 8888
```
### Step 2: Start Clients
Open multiple terminal windows for different clients.

```Bash
./client
```
Follow the prompts to connect to the server:

Server Address: ```127.0.0.1``` (or ```localhost```)

Server Port: ```8888```(or other valid port)

### Step 3: Client Commands
Once connected, you can use the following commands:

### User Management
Register:

```Plaintext
register
# Follow prompts to set username and password
```
Login:
```Plaintext
login
# Follow prompts for credentials and listening port
```
Logout:
```Plaintext
logout
```
List Users:
```Plaintext
list
# Displays online users
```
### P2P Chat & File Transfer
Initiate Chat:
```Plaintext
chat <username>
# Example: chat Bob
```
Accept/Reject Request (Receiver Side): When a request comes in, you will see:
```Plaintext
*** Incoming Chat Request from Alice ***
Do you want to accept? (Type 'y' to accept, 'n' to reject):
```
- Type y to establish a secure connection.

- Type n to reject.

Inside Chat Room:

Send Message: Just type your text and hit Enter.

Send File:

```Plaintext
sendfile <filepath>
# Example: sendfile photos/cat.jpg
```
The receiver will save the file as recv_<filename>.

Exit Chat:

```Plaintext
exit
```
## Debug & Testing
### Test Invalid Port:

```Plaintext
login_bad_port <username>
```
Sends an invalid port to the server to verify validation logic.

Technical Details
Protocol Design
Handshake: * ```REQ <Username>```: Sender initiates request.

```ACC <Username> <PublicKey>```: Receiver accepts and sends ECDH public key.

```REJECT```: Receiver declines.

File Transfer:

Header: ```__FILE_START__|filename|filesize``` (Encrypted)

Body: Chunked binary data (Encrypted)

Environment
- OS: macOS (Apple Silicon) / Linux

- Compiler: g++ (C++17 standard)

- Libraries: OpenSSL 3.0, pthread
