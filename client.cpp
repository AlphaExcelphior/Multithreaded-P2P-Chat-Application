// client.cpp
#include "crypto_utils.hpp"
#include "io_utils.hpp"
#include "client.hpp"

#include <thread>
#include <fstream>
#include <sys/stat.h> 
#include <atomic>
#include <arpa/inet.h> 
#include <sstream>
#include <vector>
#include <netdb.h>
#include <limits> 

using namespace std;

// Global variables
int pending_socket = -1;       
string pending_requester = "";
bool online;
int peer_socket = -1;

string my_username; 
unsigned char* session_key = nullptr; 
string current_peer_name = "Peer";    

// Helper function: Loop recv until specific pattern is found
string recv_until_pattern(int sock, const vector<string>& patterns) {
    string response = "";
    char tmp_buf[4096];
    
    while (true) {
        ssize_t n = recv(sock, tmp_buf, sizeof(tmp_buf) - 1, 0);
        if (n <= 0) {
            return ""; 
        }
        tmp_buf[n] = '\0';
        response += tmp_buf;
        
        for (const auto& pattern : patterns) {
            if (response.find(pattern) != string::npos) {
                return response;
            }
        }
    }
}

int build_connection() {
    char host[256];
    int port;

    std::printf("Enter server address: ");
    if (std::scanf("%255s", host) != 1) {
        std::fprintf(stderr, "ERROR: Invalid input\n");
        std::exit(1);
    }

    std::printf("Enter server port number: ");
    if (std::scanf("%d", &port) != 1) {
        std::fprintf(stderr, "ERROR: Invalid port number\n");
        std::exit(1);
    }
    
    int c;
    while ((c = getchar()) != '\n' && c != EOF);

    int sock_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (sock_fd < 0) ERR_EXIT("socket");

    struct hostent* server = gethostbyname(host);
    if (server == nullptr) {
        std::fprintf(stderr, "ERROR: no such host %s\n", host);
        std::exit(1);
    }

    struct sockaddr_in servaddr;
    std::memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = AF_INET;
    std::memcpy(&servaddr.sin_addr.s_addr, server->h_addr, server->h_length);
    servaddr.sin_port = htons(port);

    if (connect(sock_fd, reinterpret_cast<struct sockaddr*>(&servaddr), sizeof(servaddr)) < 0) {
        ERR_EXIT("connect");
    }

    std::fprintf(stderr, "Connected to %s:%d\n", host, port);

    sockaddr_in local_addr;
    socklen_t addr_len = sizeof(local_addr);
    if (getsockname(sock_fd, reinterpret_cast<struct sockaddr*>(&local_addr), &addr_len) == 0) {
        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &local_addr.sin_addr, client_ip, sizeof(client_ip));
        int client_port = ntohs(local_addr.sin_port);
        std::fprintf(stderr, "Client is using IP %s and port %d\n", client_ip, client_port);
    } else {
        ERR_EXIT("getsockname");
    }

    return sock_fd;
}

void registering(int sock_fd) {
    char send_buf[MAX_MSG_LEN];
    char recv_buf[MAX_MSG_LEN];

    std::strcpy(send_buf, "register\n");
    ssize_t cmd_sent;
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), cmd_sent);
    if (cmd_sent < 0) return;

    std::fprintf(stdout, "Enter username: ");
    if (std::fgets(send_buf, MAX_MSG_LEN, stdin) == nullptr) return;
    std::string username(send_buf);

    ssize_t sent;
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), sent);
    if (sent < 0) return;

    std::fprintf(stdout, "Enter password: ");
    if (std::fgets(send_buf, MAX_MSG_LEN, stdin) == nullptr) return;

    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), sent);
    if (sent < 0) return;

    ssize_t received;
    SAFE_READ(sock_fd, recv_buf, sizeof(recv_buf) - 1, received);
    if (received < 0) return;

    std::string repeated_string = "registration failed: user " + username.substr(0, username.size()-1) + " already exists";
    if (std::strncmp(recv_buf, repeated_string.c_str(), repeated_string.size()) == 0) {
        std::fprintf(stderr, "%s\n", recv_buf);
        return;
    }

    std::fprintf(stderr, "Server response: %s\n", recv_buf);
    std::fflush(stderr);
}

void receive_handler(int sock_fd, std::atomic<bool>& chatting) {
    char recv_buf[4096 + 128]; 
    ssize_t n;
    
    // --- 檔案接收狀態變數 ---
    bool receiving_file = false;
    std::ofstream outfile;
    long file_total_size = 0;
    long file_received_size = 0;
    string current_filename = "";
    // -----------------------

    while (chatting) {
        memset(recv_buf, 0, sizeof(recv_buf));
        n = recv(sock_fd, recv_buf, sizeof(recv_buf), 0);
        if (n <= 0) {
            if (chatting) std::cout << "\n[" << current_peer_name << " disconnected]\n";
            chatting = false;
            break;
        }

        string received_data(recv_buf, n);
        string decrypted_msg = aes_decrypt(received_data, session_key);

        if (decrypted_msg.empty()) continue; 

        // 1. 正在接收檔案模式
        if (receiving_file) {
            // 寫入檔案
            outfile.write(decrypted_msg.data(), decrypted_msg.size());
            file_received_size += decrypted_msg.size();

            // 檢查是否接收完畢
            if (file_received_size >= file_total_size) {
                outfile.close();
                receiving_file = false;
                std::cout << "\n[System] File received: recv_" << current_filename << " (" << file_received_size << " bytes)\n";
                // 這裡不 continue，因為如果黏包，後面可能還有文字訊息（雖然機率低）
            }
        } 
        else {
            // 2. 一般模式：檢查是否為檔案 Metadata
            string tag = "__FILE_START__|";
            size_t tag_pos = decrypted_msg.find(tag);

            if (tag_pos == 0) { // 必須從頭開始匹配
                string content = decrypted_msg.substr(tag.size());
                size_t delimiter_pos = content.find('|');
                
                if (delimiter_pos != string::npos) {
                    current_filename = content.substr(0, delimiter_pos);
                    // 加入 try-catch 防止 stoi 失敗
                    try {
                        file_total_size = stol(content.substr(delimiter_pos + 1));
                    } catch (...) {
                        file_total_size = 0;
                    }

                    // [FIX] 處理 0 byte 檔案或解析錯誤，避免進入無限等待
                    if (file_total_size <= 0) {
                        string save_name = "recv_" + current_filename;
                        std::ofstream empty_file(save_name, std::ios::binary);
                        empty_file.close();
                        std::cout << "\n[System] Received empty file: " << save_name << "\n";
                        continue; 
                    }

                    // 開啟檔案準備接收
                    string save_name = "recv_" + current_filename;
                    outfile.open(save_name, std::ios::binary);
                    
                    if (outfile.is_open()) {
                        receiving_file = true;
                        file_received_size = 0;
                        std::cout << "\n[System] Incoming file: " << current_filename << " (" << file_total_size << " bytes). Receiving...\n";
                    } else {
                        std::cout << "\n[Error] Cannot create file: " << save_name << "\n";
                    }
                }
            } else {
                // 3. 普通聊天訊息
                std::cout << current_peer_name << ": " << decrypted_msg << std::endl; 
            }
        }
    }
}

void send_file(int sock, string filepath) {
    // 1. 開啟檔案
    std::ifstream infile(filepath, std::ios::binary | std::ios::ate);
    if (!infile) {
        std::cout << "[Error] File not found: " << filepath << "\n";
        return;
    }

    // 2. 取得檔案大小與檔名
    long filesize = infile.tellg();
    infile.seekg(0, std::ios::beg); // 回到檔案開頭

    // 從路徑中提取純檔名 (例如 data/photo.jpg -> photo.jpg)
    string filename = filepath;
    size_t last_slash = filename.find_last_of("/\\");
    if (last_slash != string::npos) filename = filename.substr(last_slash + 1);

    std::cout << "[System] Sending file: " << filename << " (" << filesize << " bytes)...\n";

    // 3. 傳送 Metadata (加密)
    // 格式: __FILE_START__|filename|filesize
    string meta = "__FILE_START__|" + filename + "|" + std::to_string(filesize);
    string encrypted_meta = aes_encrypt(meta, session_key);
    
    ssize_t sent;
    SAFE_WRITE(sock, encrypted_meta.data(), encrypted_meta.size(), sent);
    
    // 稍微睡一下確保 Metadata 先被處理 (非必須，但在 localhost 測試有助於避免黏包)
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // 4. 分塊讀取、加密、傳送
    char buffer[2048]; // 讀取 buffer
    long total_sent = 0;
    
    while (total_sent < filesize) {
        infile.read(buffer, sizeof(buffer));
        std::streamsize bytes_read = infile.gcount();
        if (bytes_read <= 0) break;

        // 必須將 buffer 轉為 string 進行加密 (注意處理 binary data)
        string chunk(buffer, bytes_read);
        string encrypted_chunk = aes_encrypt(chunk, session_key);

        SAFE_WRITE(sock, encrypted_chunk.data(), encrypted_chunk.size(), sent);
        if (sent < 0) {
            std::cout << "[Error] Connection lost during file transfer.\n";
            return;
        }
        total_sent += bytes_read;
        
        // 顯示進度條 (可選)
        // std::cout << "\rSending: " << (total_sent * 100 / filesize) << "%" << std::flush;
    }
    infile.close();
    std::cout << "\n[System] File sent successfully.\n";
}

void enter_chat_room(int sock) {
    std::cout << "--- Secure Chat with " << current_peer_name << " ---\n";
    std::cout << "Commands: Type 'exit' to quit, 'sendfile <path>' to send a file.\n";
    
    std::atomic<bool> chatting(true);
    std::thread receiver(receive_handler, sock, std::ref(chatting));

    string input_line;
    while (chatting) {
        if (!std::getline(std::cin, input_line)) break;

        // 移除可能的空白
        if (input_line.empty()) continue;

        if (input_line == "exit") {
            chatting = false;
            break;
        }
        
        // --- 檢查是否為傳檔指令 ---
        if (input_line.substr(0, 9) == "sendfile ") {
            string path = input_line.substr(9);
            // 移除前後空白 (Trim)
            path.erase(0, path.find_first_not_of(" \t"));
            path.erase(path.find_last_not_of(" \t") + 1);
            
            if (!path.empty()) {
                send_file(sock, path);
            } else {
                std::cout << "Usage: sendfile <filepath>\n";
            }
            continue; // 傳檔後不當作一般訊息傳送
        }

        // 加密訊息 (一般聊天)
        string encrypted = aes_encrypt(input_line, session_key);

        ssize_t sent;
        SAFE_WRITE(sock, encrypted.data(), encrypted.size(), sent);
        
        if (sent < 0) {
            std::cout << "[Connection Error]\n";
            chatting = false;
        }
    }

    shutdown(sock, SHUT_RDWR);
    close(sock);
    if (receiver.joinable()) receiver.join();
    
    if (session_key) { OPENSSL_free(session_key); session_key = nullptr; }
    peer_socket = -1;
    std::cout << "--- Left Chat Room ---\n";
}

void listener_thread(int port) {
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("Socket creation failed");
        return;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    // [FIX] Use ::bind to avoid ambiguity with std::bind
    if (::bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("Bind failed");
        close(listen_fd);
        return;
    }

    if (listen(listen_fd, 5) < 0) {
        perror("Listen failed");
        close(listen_fd);
        return;
    }

    while (online) {
        struct sockaddr_in client_addr;
        socklen_t len = sizeof(client_addr);
        int conn_fd = accept(listen_fd, (struct sockaddr*)&client_addr, &len);
        if (conn_fd < 0) continue;

        string msg = recv_until_pattern(conn_fd, {"\n"});
        if (msg.empty()) { close(conn_fd); continue; }

        if (msg.find("REQ") == 0) {
            string requester = msg.substr(4);
            requester.erase(requester.find_last_not_of("\n\r") + 1);

            if (pending_socket != -1) {
                string reply = "REJECT";
                send(conn_fd, reply.c_str(), reply.size(), 0);
                close(conn_fd);
            } else {
                pending_socket = conn_fd;
                pending_requester = requester;

                std::cout << "\n\n*** Incoming Chat Request from " << requester << " ***\n";
                std::cout << "Do you want to accept? (Type 'y' to accept, 'n' to reject): ";
                std::cout.flush();
            }
        } else {
            close(conn_fd);
        }
    }
    close(listen_fd);
}

int start_listening(int listening_port) {
    std::thread(listener_thread, listening_port).detach();
    return listening_port;
}

void start_chat(int server_fd, string target_user) {
    if (target_user == my_username) {
        std::cout << "You cannot chat with yourself.\n";
        return;
    }
    char send_buf[MAX_MSG_LEN];
    char recv_buf[MAX_MSG_LEN];
    //std::cout << "[DEBUG] Requesting IP for " << target_user << " from server...\n";
    
    strcpy(send_buf, "get-ip\n");
    ssize_t sent;
    SAFE_WRITE(server_fd, send_buf, strlen(send_buf), sent);
    
    snprintf(send_buf, MAX_MSG_LEN, "%s\n", target_user.c_str());
    SAFE_WRITE(server_fd, send_buf, strlen(send_buf), sent);

    ssize_t received;
    SAFE_READ(server_fd, recv_buf, sizeof(recv_buf) - 1, received);
    
    string resp(recv_buf);
    //std::cout << "[DEBUG] Server replied: " << resp;
    if (resp.find("NOT_FOUND") != string::npos) {
        std::cout << "User not found or not online.\n";
        return;
    }

    size_t colon_pos = resp.find(':');
    string ip_str = resp.substr(0, colon_pos);
    int port = stoi(resp.substr(colon_pos + 1));
    //std::cout << "[DEBUG] Parsed Address: " << ip_str << ":" << port << "\n";

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(port);
    
    if (inet_pton(AF_INET, ip_str.c_str(), &serv_addr.sin_addr) <= 0) {
        std::cout << "Invalid address/ Address not supported \n";
        return;
    }
    //std::cout << "[DEBUG] Connecting to peer...\n";
    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        std::cout << "Connection Failed \n";
        return;
    }
    //std::cout << "[DEBUG] Connected to peer! Sending Handshake...\n";

    string req = "REQ " + my_username + "\n";
    SAFE_WRITE(sock, req.c_str(), req.size(), sent);

    std::cout << "Waiting for " << target_user << " to accept...\n";

    string response = recv_until_pattern(sock, {"REJECT", "-----END PUBLIC KEY-----"});
    if (response.empty()) {
        std::cout << "Connection closed by peer.\n";
        close(sock);
        return;
    }

    if (response.find("REJECT") != string::npos) {
        std::cout << "User " << target_user << " rejected your chat request.\n";
        close(sock);
        return;
    }

    if (response.find("ACC") == 0) {
        stringstream ss(response);
        string cmd;
        ss >> cmd >> current_peer_name; 
        
        size_t pem_pos = response.find("-----BEGIN PUBLIC KEY-----");
        if (pem_pos == string::npos) {
            std::cerr << "Error: Peer accepted but sent no valid key.\n";
            close(sock);
            return;
        }
        
        string full_peer_pem = response.substr(pem_pos);

        EVP_PKEY* my_dh_key = generate_dh_key();
        if (!my_dh_key) {
            std::cerr << "Error: Failed to generate my DH key.\n";
            close(sock);
            return;
        }
        
        string my_pub_pem = get_public_key_pem(my_dh_key);
        SAFE_WRITE(sock, my_pub_pem.c_str(), my_pub_pem.size(), sent);

        EVP_PKEY* peer_pub_key = load_public_key_pem(full_peer_pem);
        if (peer_pub_key == nullptr) {
            std::cerr << "Error: Failed to parse peer's public key (OpenSSL error).\n";
            EVP_PKEY_free(my_dh_key);
            close(sock);
            return;
        }

        size_t secret_len;
        session_key = derive_secret(my_dh_key, peer_pub_key, secret_len);

        EVP_PKEY_free(my_dh_key);
        EVP_PKEY_free(peer_pub_key);

        if (session_key == nullptr) {
             std::cerr << "Error: Failed to derive shared secret.\n";
             close(sock);
             return;
        }

        std::cout << "Secure connection established with " << current_peer_name << "!\n";
        peer_socket = sock;
        enter_chat_room(sock);
    } else {
        std::cout << "Unknown response during handshake.\n";
        close(sock);
    }
}

int login(int sock_fd) {
    if (online){
        cout << "You are already logged in.\nPlease logout first to login again.\n";
        return 0;
    }
    char send_buf[MAX_MSG_LEN];
    char recv_buf[MAX_MSG_LEN];

    std::strcpy(send_buf, "login\n");
    ssize_t cmd_sent;
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), cmd_sent);
    if (cmd_sent < 0) ERR_EXIT("write");
    string username;
    while(1){
        std::fprintf(stdout, "Enter username: ");
        memset(send_buf, 0, sizeof(send_buf));
        if (std::fgets(send_buf, MAX_MSG_LEN, stdin) == nullptr) return -1;
        username = send_buf;
        username.erase(username.find_last_not_of(" \n\r\t") + 1);

        ssize_t wret;
        SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), wret);
        if (wret < 0) ERR_EXIT("write");
        memset(send_buf, 0, sizeof(send_buf));

        std::fprintf(stdout, "Enter password: ");
        memset(send_buf, 0, sizeof(send_buf));
        if (std::fgets(send_buf, MAX_MSG_LEN, stdin) == nullptr) return -1;

        SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), wret);
        if (wret < 0) ERR_EXIT("write");
        memset(send_buf, 0, sizeof(send_buf));

        ssize_t received;
        SAFE_READ(sock_fd, recv_buf, sizeof(recv_buf) - 1, received);
        if (received < 0) return -1;

        string nouser_string = "login failed: user " + username + " not found";
        if (std::strncmp(recv_buf, nouser_string.c_str(), nouser_string.size()) == 0) { 
            std::cout << nouser_string << std::endl;
            return 0;
        }
        else if (std::strncmp(recv_buf, "login successful", 16) == 0) {
            break; 
        } else if (std::strncmp(recv_buf, "login failed: the user is already logged in by another client", 61) == 0) {
            std::cout << "You are already logged in by another client.\n";
            return 0;
        } else {
            std::fprintf(stderr, "%s\n", recv_buf);
        }
    }
    cout << "Login successful!\nplease enter your listening port:\n";

    int listening_port = 0;
    while (true) {
        std::cin >> listening_port;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        while (listening_port < 1024 || listening_port > 32767) {
            cout << "Invalid port number. Please enter a port between 1024 and 32767: \n";
            cin >> listening_port;
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        }
        snprintf(send_buf, sizeof(send_buf), "%d\n", listening_port);
        ssize_t wr;
        SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), wr);
        if (wr < 0) {
            std::fprintf(stderr, "ERROR: Failed to send listening port to server\n");
            return -1;
        }
        ssize_t rd;
        SAFE_READ(sock_fd, recv_buf, sizeof(recv_buf) - 1, rd);
        if (rd <= 0) {
            std::fprintf(stderr, "ERROR: Failed to read server response or connection closed\n");
            return -1;
        }

        if (std::strncmp(recv_buf, "Listening port set successfully", 32) == 0) {
            break; 
        } else {
            cout << "Repeated listening port. Please enter a different port:\n";
        }
    }

    std::fprintf(stderr, "Server response: %s\n", recv_buf);
    std::fflush(stderr);
    start_listening(listening_port);

    online = true;
    my_username = username;
    return listening_port;
}

void login_bad_port(int sock_fd, string arg_username) {
    if (online) {
        cout << "You are already logged in.\n";
        return;
    }
    char send_buf[MAX_MSG_LEN];
    char recv_buf[MAX_MSG_LEN];

    // 1. 傳送 Login 指令
    std::strcpy(send_buf, "login\n");
    ssize_t cmd_sent;
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), cmd_sent);
    usleep(100000); 

    // 2. 處理 Username
    string username = arg_username;
    if (username.empty()) {
        std::cout << "Enter username: ";
        if (!std::getline(std::cin, username)) return;
    }
    username.erase(username.find_last_not_of(" \n\r\t") + 1);
    
    snprintf(send_buf, MAX_MSG_LEN, "%s\n", username.c_str());
    ssize_t sent;
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), sent);

    // 3. 輸入密碼
    std::cout << "Enter password: ";
    string password;
    if (!std::getline(std::cin, password)) return;
    snprintf(send_buf, MAX_MSG_LEN, "%s\n", password.c_str());
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), sent);

    // 4. 檢查帳密驗證
    ssize_t received;
    SAFE_READ(sock_fd, recv_buf, sizeof(recv_buf) - 1, received);
    
    if (string(recv_buf).find("login successful") == string::npos) {
        std::cout << "Server response: " << recv_buf;
        return;
    }
    std::cout << recv_buf; 
    usleep(100000); 

    // 5. [測試] 傳送無效 Port
    std::cout << "[Test] Sending invalid port 99999 to server...\n";
    std::strcpy(send_buf, "99999\n");
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), sent);

    // 6. 接收錯誤訊息
    SAFE_READ(sock_fd, recv_buf, sizeof(recv_buf) - 1, received);
    std::cout << "Server response: " << recv_buf << std::endl;

    // ==========================================
    // [FIX] 新增：讓使用者輸入正確 Port 以完成登入，同步狀態
    // ==========================================
    std::cout << "Now, please enter a valid port to complete login: ";
    int listening_port = 0;
    while (true) {
        std::cin >> listening_port;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        
        // 傳送輸入的 Port
        snprintf(send_buf, sizeof(send_buf), "%d\n", listening_port);
        SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), sent);

        // 讀取 Server 回應
        SAFE_READ(sock_fd, recv_buf, sizeof(recv_buf) - 1, received);
        
        // 判斷是否成功
        if (std::strncmp(recv_buf, "Listening port set successfully", 31) == 0) {
            std::cout << "Server response: " << recv_buf << "\n";
            break; 
        } else {
            // 可能是 Port 重複或無效，印出錯誤並重試
            std::cout << "Server response: " << recv_buf; 
        }
    }

    // 啟動 Listener 並更新 Client 狀態
    start_listening(listening_port);
    online = true;           // <--- 關鍵：更新狀態
    my_username = username;  // <--- 關鍵：更新名字
    std::cout << "Login fully completed. You are now online.\n";
}

int logout(int sock_fd) {
    if (!online) {
        std::fprintf(stderr, "You are not logged in.\n");
        return -1;
    }
    char send_buf[MAX_MSG_LEN];
    char recv_buf[MAX_MSG_LEN];

    std::strcpy(send_buf, "logout\n");
    ssize_t cmd_sent;
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), cmd_sent);
    if (cmd_sent < 0) return -1;

    std::memset(recv_buf, 0, sizeof(recv_buf));
    ssize_t received;
    SAFE_READ(sock_fd, recv_buf, sizeof(recv_buf) - 1, received);
    if (received < 0) ERR_EXIT("read");
    else if (received == 0) { std::fprintf(stderr, "Server closed connection\n"); return -1; }

    std::fprintf(stderr, "Server response: %s\n", recv_buf);
    std::fflush(stderr);
    online = false;

    return 0;
}

void list(int sock_fd) {
    char send_buf[MAX_MSG_LEN];
    char recv_buf[MAX_MSG_LEN];

    std::strcpy(send_buf, "list\n");
    ssize_t cmd_sent;
    SAFE_WRITE(sock_fd, send_buf, std::strlen(send_buf), cmd_sent);
    if (cmd_sent < 0) ERR_EXIT("write");

    std::memset(recv_buf, 0, sizeof(recv_buf));
    ssize_t received;
    SAFE_READ(sock_fd, recv_buf, sizeof(recv_buf) - 1, received);
    if (received < 0) {
        ERR_EXIT("read");
    } else if (received == 0) {
        std::fprintf(stderr, "Server closed connection\n");
        return;
    }

    std::fprintf(stderr, "Online users:\n%s\n", recv_buf);
    std::fflush(stderr);
}

int main() {
    int sock_fd = build_connection();
    if (sock_fd < 0) return 1;

    online = false;
    std::string user_input;
    
    while(true){
        std::cout << "register | login | logout | list | chat <username>:" << std::endl;
        
        if (!std::getline(std::cin, user_input)) break;
        
        if (user_input.empty()) continue;

        if (pending_socket != -1) {
            if (user_input == "y" || user_input == "Y") {
                std::cout << "Accepting chat with " << pending_requester << "...\n";
                int conn_fd = pending_socket;
                
                EVP_PKEY* my_dh_key = generate_dh_key();
                string my_pub_pem = get_public_key_pem(my_dh_key);

                string reply = "ACC " + my_username + " " + my_pub_pem;
                send(conn_fd, reply.c_str(), reply.size(), 0);

                string peer_pem = recv_until_pattern(conn_fd, {"-----END PUBLIC KEY-----"});
                if (!peer_pem.empty()) {
                    EVP_PKEY* peer_pub_key = load_public_key_pem(peer_pem);
                    size_t secret_len;
                    session_key = derive_secret(my_dh_key, peer_pub_key, secret_len);
                    EVP_PKEY_free(peer_pub_key);
                    EVP_PKEY_free(my_dh_key);

                    current_peer_name = pending_requester;
                    peer_socket = conn_fd;
                    
                    pending_socket = -1;
                    pending_requester = "";
                    
                    enter_chat_room(conn_fd);
                } else {
                    close(conn_fd);
                    pending_socket = -1;
                }
                continue; 

            } else if (user_input == "n" || user_input == "N") {
                std::cout << "Rejected chat request from " << pending_requester << ".\n";
                string reply = "REJECT";
                send(pending_socket, reply.c_str(), reply.size(), 0);
                close(pending_socket);
                
                pending_socket = -1;
                pending_requester = "";
                continue; 
            }
        }

        string command;
        string argument;
        size_t space_pos = user_input.find(' ');
        if (space_pos != string::npos) {
            command = user_input.substr(0, space_pos);
            argument = user_input.substr(space_pos + 1);
        } else {
            command = user_input;
        }

        if (command == "register") {
            registering(sock_fd);
        } else if (command == "login") {
            login(sock_fd);
        } else if (command == "login_bad_port") {
            login_bad_port(sock_fd, argument);
        } else if (command == "logout") {
            logout(sock_fd);
        } else if (command == "list") {
            list(sock_fd);
        } else if (command == "chat") {
            if (!online) {
                std::cout << "Please login first.\n";
                continue;
            }
            
            if (argument.empty()) {
                if (peer_socket != -1) {
                    enter_chat_room(peer_socket);
                } else {
                    std::cout << "Usage: chat <username>\n";
                }
            } 
            else {
                start_chat(sock_fd, argument);
            }
        } 
    }
    close(sock_fd);
    return 0;
}

