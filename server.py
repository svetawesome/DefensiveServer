import struct
import socket
import uuid

from Crypto.Random import get_random_bytes
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

SERVER_VERSION = 3
# client request codes
SIGN_REQUEST = 825
SEND_PUBLIC_KEY = 826
RECONNECT_REQUEST = 827
FILE_SEND = 828
CRC_OK = 900
CRC_NOT_OK_RESEND = 901
CRC_NOT_OK_BAIL = 902
# server respond codes
SIGN_SUCCESS = 1600
SIGN_FAILED = 1601
RECEIVED_PUBKEY_SENT_AES = 1602
FILE_RECEIVED = 1603
MSG_RECEIVED = 1604
RECONNECT_APPROVE = 1605
RECONNECT_NOT_APPROVE = 1606
SERVER_ERROR = 1607


class ClientMessage:
    # format of header from client 16 clientID 1 version 2 code 4 payload size
    format = "<16sBHI"
    size = struct.calcsize(format)

    def __init__(self, client_id=b"", version=0, code=0, payload_size=0):
        self.client_id = client_id
        self.version = version
        self.code = code
        self.payload_size = payload_size
        self.payload = b""

    def read_header(self, header):
        self.client_id, self.version, self.code, self.payload_size = struct.unpack(self.format, header)

    def set_payload(self, new_payload):
        if (len(new_payload) != self.payload_size):
            raise ValueError("payload size not matching the size in the header")
        self.payload = new_payload


class ServerMessage:
    format = "<BHI"
    size = struct.calcsize(format)

    def __init__(self, version, code, payload):
        self.version = version
        self.code = code
        self.payload_size = len(payload)
        self.payload = payload

    def form_message(self):
        header = struct.pack(self.format, self.version, self.code, self.payload_size)
        return header + self.payload


def read_port(filename):
    try:
        with open(filename, "r") as f:
            line = f.readline()
            port_num = int(line)
            return port_num
    except Exception as e:
        print(f"Error: {e} \nUsing default port 1369")
        return 1369


def client_registry(clients, client_name):
    if client_name in clients:
        return SIGN_FAILED
    else:
        new_client_id = uuid.uuid4().bytes
        clients[client_name] = {
            'id' : new_client_id,
            'public_key':None,
            'aes_key':None
        }
        return SIGN_SUCCESS


def read_client_message(conn):
    c_header = conn.recv(ClientMessage.size)
    if not c_header:
        return None
    msg = ClientMessage()
    msg.read_header(c_header)
    if msg.payload_size > 0:
        c_payload = conn.recv(msg.payload_size)
        msg.set_payload(c_payload)
    return msg


def create_response_with_aes_key(client_id,public_key,response_code):
    aes_key = get_random_bytes(32)
    cipher_rsa = PKCS1_OAEP.new(public_key)
    encrypted_aes = cipher_rsa.encrypt(aes_key)
    aes_payload = client_id + encrypted_aes
    aes_msg = ServerMessage(SERVER_VERSION, response_code, aes_payload)
    aes_data_to_send = aes_msg.form_message()
    return aes_data_to_send,aes_key


def main():
    HOST = '127.0.0.1'
    port_num = read_port("port.info")
    clients = {}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, port_num))
        s.listen()
        print(f"listening on port {port_num}")
        while True:
            conn, addr = s.accept()
            print('connected by', addr)
            is_client_active = True
            while is_client_active:
                try:
                    msg = read_client_message(conn)
                    if not msg:
                        is_client_active = False
                        continue
                    clean_client_name = msg.payload.split(b'\x00')[0].decode('utf-8')
                    # בדיקת תקינות של הודעה שהתקבלה
                    print(f"Code: {msg.code}")
                    print(f"Name: {clean_client_name}")
                    # סיימנו בדיקה
                    if msg.code == SIGN_REQUEST:
                        response_code = client_registry(clients, clean_client_name)
                        if response_code == SIGN_SUCCESS:
                            new_client_id = clients[clean_client_name]['id']
                            print(f"[SIGN_UP] Registration successful. Client: '{clean_client_name}', ID: {new_client_id}")
                            response_msg = ServerMessage(SERVER_VERSION, SIGN_SUCCESS, new_client_id)
                            data_to_send = response_msg.form_message()
                            conn.sendall(data_to_send)
                            key_msg = read_client_message(conn)
                            public_key = key_msg.payload[255:]
                            client_rsa_key = RSA.import_key(public_key)
                            clients[clean_client_name]['public_key'] = client_rsa_key
                            print(f"[SIGN_UP] Public RSA key received and saved in dictionary for '{clean_client_name}'.")
                            aes_data_to_send, aes_key = create_response_with_aes_key(new_client_id,client_rsa_key,RECEIVED_PUBKEY_SENT_AES)
                            clients[clean_client_name]['aes_key'] = aes_key
                            print(f"[SIGN_UP] Generated AES key, encrypted it. Sending Code 1602 to '{clean_client_name}'.")
                            conn.sendall(aes_data_to_send)


                        else:
                            response_msg = ServerMessage(SERVER_VERSION, SIGN_FAILED, b"")
                            data_to_send = response_msg.form_message()
                            conn.sendall(data_to_send)
                    elif msg.code == RECONNECT_REQUEST:
                        print(f"[RECONNECT] Request received from '{clean_client_name}' with ID: {msg.client_id}")
                        if (clean_client_name in clients and clients[clean_client_name]['id'] == msg.client_id
                                and clients[clean_client_name]['public_key'] is not None):
                            aes_data_to_send, aes_key = create_response_with_aes_key(clients[clean_client_name]['id'],
                                                                                     clients[clean_client_name]['public_key'], RECONNECT_APPROVE)
                            clients[clean_client_name]['aes_key'] = aes_key
                            print(f"[RECONNECT] Client verified! New AES key generated. Sending Code 1605.")
                            conn.sendall(aes_data_to_send)
                        else:
                            fail_msg = ServerMessage(SERVER_VERSION,RECONNECT_NOT_APPROVE,msg.client_id)
                            data_to_send = fail_msg.form_message()
                            print(f"[RECONNECT] Verification FAILED for '{clean_client_name}'. Sending Code 1606.")
                            conn.sendall(data_to_send)
                    print(f"\n[DEBUG] Current state of clients dictionary:\n{clients}\n")
                except (ConnectionResetError,BrokenPipeError):
                    print("client disconnected abruptly.")
                    is_client_active = False
            conn.close()


if __name__ == "__main__":
    main()
