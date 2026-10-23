import struct
import socket
import uuid


SERVER_VERSION = 3
#client request codes
SIGN_REQUEST = 825
SEND_PUBLIC_KEY = 826
RECONNECT_REQUEST = 827
FILE_SEND = 828
CRC_OK = 900
CRC_NOT_OK_RESEND = 901
CRC_NOT_OK_BAIL = 902
#server respond codes
SIGN_SUCCESS = 1600
SIGN_FAILED = 1601
RCVD_PUBKEY_SENT_AES = 1602
FILE_RECEIVED = 1603
MSG_RECEIVED = 1604
RECONNECT_APPROVE = 1605
RECONNECT_NOT_APPROVE = 1606
SRVR_ERROR = 1607

class ClientMessage:
    format = "<16sBHI" #format of header from client 16 clientID 1 version 2 code 4 payload size
    size =  struct.calcsize(format)

    def __init__(self, client_id = b"" , version = 0 , code = 0, payload_size = 0 ):
        self.client_id = client_id
        self.version = version
        self.code = code
        self.payload_size = payload_size
        self.payload = b""


    def read_header (self, header):
        self.client_id , self.version, self.code, self.payload_size = struct.unpack(self.format,header)


    def set_payload (self, new_payload):
        if (len(new_payload) != self.payload_size):
            raise ValueError("payload size not matching the size in the header")
        self.payload = new_payload

class ServerMessage:
    format = "<BHI"
    size = struct.calcsize(format)

    def __init__(self, version , code , payload ):
        self.version = version
        self.code = code
        self.payload_size = len(payload)
        self.payload = payload

    def form_message(self):
        header = struct.pack(self.format,self.version,self.code,self.payload_size)
        return header+self.payload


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
    if client_name in clients :
        return SIGN_FAILED
    else :
        new_client_id = uuid.uuid4().bytes
        clients[client_name] = new_client_id
        return SIGN_SUCCESS

def main():

    HOST = '127.0.0.1'
    port_num = read_port("port.info")
    clients = {}
    with socket.socket (socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST,port_num))
        s.listen()
        print(f"listening on port {port_num}")
        while True:
            conn, addr = s.accept()
            print('connected by', addr)
            msg = ClientMessage()
            c_header = conn.recv(ClientMessage.size)
            msg.read_header(c_header)
            c_payload = conn.recv(msg.payload_size)
            msg.set_payload(c_payload)
            clean_client_name = msg.payload.split(b'\x00')[0].decode('utf-8')
            # בדיקת תקינות של הודעה שהתקבלה
            print(f"Code: {msg.code}")
            print(f"Name: {clean_client_name}")
            #סיימנו בדיקה
            if msg.code == SIGN_REQUEST :
                 response_code = client_registry(clients,clean_client_name)
                 if response_code == SIGN_SUCCESS:
                     new_client_id = clients[clean_client_name]
                     response_msg = ServerMessage(SERVER_VERSION, SIGN_SUCCESS, new_client_id)
                     data_to_send = response_msg.form_message()
                     conn.sendall(data_to_send)
                 else:
                     response_msg = ServerMessage(SERVER_VERSION, SIGN_FAILED, b"")
                     data_to_send = response_msg.form_message()
                     conn.sendall(data_to_send)







if __name__ == "__main__":
    main()

