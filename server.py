import struct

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