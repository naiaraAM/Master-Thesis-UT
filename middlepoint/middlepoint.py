from enum import Enum
import errno
import json
import logging
import os
import socket
import threading


class Response:
    def __init__(self, status_code: int | None = None, payload: str | None = None):
        self.status_code = status_code
        self.payload = payload


class DataPackage:
    def __init__(self, source_id: str, payload: str):
        self.source_id = source_id
        self.payload = payload


from typing import TypedDict, Dict, Any

HOSTNAME = "0.0.0.0"
PORT = 8085
logger = logging.getLogger("middlepoint")

class Device(TypedDict):
    id: str
    role: str
    ip: str
    port: int
    connection: Any

class Pairing(TypedDict):
    device_1: Device
    device_2: Device

Pairings = Dict[str, Pairing]

class ConnectionCode(Enum):
    NEW_CONNECTION = 1
    RE_CONNECTION = 2
    ERROR = -1
    
class CommunicationCode(Enum):
    SUCCESS = 1
    INCOMPLETE_PAIRING = -1
    NOT_SUCH_PAIRING = -2
    


class Server:
    def __init__(self, hostname: str = None, port: int = None):
        self.hostname = hostname if hostname is not None else HOSTNAME
        self.port = port if port is not None else PORT
        self._clients = {}
        self._clients_lock = threading.Lock()
        self._stop_event = threading.Event()

        self._pairings: Pairings = {}  # dict to store the pair pc - app
        self._pairings_lock = threading.Lock()
        
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.hostname, self.port))
            s.listen()
            s.settimeout(1.0)  # allow periodic wake to check stop event
            while not self._stop_event.is_set():
                try:
                    conn, addr = s.accept()
                    threading.Thread(
                        target=self._handle_client,
                        args=(conn, addr),
                        daemon=True,
                    ).start()
                except socket.timeout:
                    continue
                except KeyboardInterrupt:
                    logger.info("Server stopped by user.")
                    self._stop_event.set()
                    break
                except OSError as e:
                    logger.warning(f"Socket error in accept(): {e}")
                    break
        finally:
            self._shutdown(s)


    def _shutdown(self, s: socket.socket | None):
        logger.info("Shutting down server and closing all connections...")
        # Close paired device connections
        with self._pairings_lock:
            for pairing_id, pairing in list(self._pairings.items()):
                for key in ("device_1", "device_2"):
                    device = pairing.get(key)
                    if device is None:
                        continue
                    conn = device.get("connection")
                    if conn:
                        try:
                            conn.shutdown(socket.SHUT_RDWR)
                        except OSError as e:
                            if e.errno != errno.EBADF:
                                logger.debug(f"shutdown error: {e}")
                        except Exception:
                            logger.debug("Exception shutting down connection", exc_info=True)
                        try:
                            conn.close()
                        except OSError as e:
                            if e.errno != errno.EBADF:
                                logger.debug(f"close error: {e}")
                        device["connection"] = None

        # Close any direct client mappings
        with self._clients_lock:
            for client_id, conn in list(self._clients.items()):
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError as e:
                    if e.errno != errno.EBADF:
                        logger.debug(f"shutdown error: {e}")
                except Exception:
                    logger.debug("Exception shutting down client", exc_info=True)
                try:
                    conn.close()
                except OSError as e:
                    if e.errno != errno.EBADF:
                        logger.debug(f"close error: {e}")
                except Exception:
                    logger.debug("Exception closing client", exc_info=True)
            self._clients.clear()

        # Close listening socket
        if s:
            try:
                s.close()
            except Exception:
                logger.debug("Exception closing listening socket", exc_info=True)


    def _register_client(self, client_id: str, conn):
        with self._clients_lock:
            old = self._recover_conn(client_id)
            
            if old is not None and old is not conn:
                try:
                    old.shutdown(socket.SHUT_RDWR)
                except OSError as e:
                    if e.errno != errno.EBADF:
                        logger.warning(f"Error shutting down old connection: {e}")
                except Exception as e:
                    logger.warning(f"Error shutting down old connection: {e}")
                try:
                    old.close()
                except OSError as e:
                    if e.errno != errno.EBADF:
                        logger.warning(f"Error closing old connection: {e}")
                except Exception as e:
                    logger.warning(f"Error closing old connection: {e}")

            self._update_conn(client_id, conn)

    def _unregister_client(self, client_id: str, conn):
        with self._clients_lock:
            if self._clients.get(client_id) is conn:
                del self._clients[client_id]

    def _get_client(self, client_id: str):
        with self._clients_lock:
            return self._recover_conn(client_id)


    def _register_device(self, pairing_id: str, device_id: str, role: str, ip: str, port: int) -> ConnectionCode:    
        with self._pairings_lock:
            if pairing_id not in self._pairings and role == "pc":  # pc handshake
                device: Device = {
                    "id": device_id,
                    "role": role,
                    "ip": ip,
                    "port": port,
                    "connection": None,
                }
                self._pairings[pairing_id] = {"device_1": device, "device_2": None}
                return ConnectionCode.NEW_CONNECTION

            if pairing_id in self._pairings:
                device_1 = self._pairings[pairing_id].get("device_1")
                device_2 = self._pairings[pairing_id].get("device_2")

                if device_1 is not None and device_1.get("id") == device_id:  # reconnection from pc side
                    device_1["ip"] = ip
                    device_1["port"] = port
                    return ConnectionCode.RE_CONNECTION

                if device_2 is not None and device_2.get("id") == device_id:  # reconnection from app side
                    device_2["ip"] = ip
                    device_2["port"] = port
                    return ConnectionCode.RE_CONNECTION

                if role == "app":  # connection from app side
                    if self._pairings[pairing_id].get("device_2") is None:
                        device: Device = {
                            "id": device_id,
                            "role": role,
                            "ip": ip,
                            "port": port,
                            "connection": None,
                        }
                        self._pairings[pairing_id]["device_2"] = device
                        return ConnectionCode.NEW_CONNECTION

        return ConnectionCode.ERROR

    def     _recover_conn(self, device_id: str):
        with self._pairings_lock:
            for pairing_id, pairing in self._pairings.items():
                device_1 = pairing.get("device_1")
                device_2 = pairing.get("device_2")

                if device_1 is not None and device_1.get("id") == device_id:
                    return device_1.get("connection")
                if device_2 is not None and device_2.get("id") == device_id:
                    return device_2.get("connection")
        return None

    def _update_conn(self, device_id: str, conn):
        with self._pairings_lock:
            for pairing_id, pairing in self._pairings.items():
                device_1 = pairing.get("device_1")
                device_2 = pairing.get("device_2")

                if device_1 is not None and device_1.get("id") == device_id:
                    device_1["connection"] = conn
                elif device_2 is not None and device_2.get("id") == device_id:
                    device_2["connection"] = conn

    def _clear_connection(self, pairing_id: str, device_id: str, conn):
        if not pairing_id or not device_id:
            return
        with self._pairings_lock:
            pairing = self._pairings.get(pairing_id)
            if not pairing:
                return

            def clear_device(key: str) -> bool:
                device = pairing.get(key)
                if device is None:
                    return False
                if device.get("id") == device_id and device.get("connection") is conn:
                    device["connection"] = None
                    return True
                return False

            cleared = clear_device("device_1") or clear_device("device_2")

            if not cleared:
                return

    def _verify_connection(self, source_id: str, destination_id: str) -> bool:
        with self._pairings_lock:
            for pairing_id, pairing in self._pairings.items():
                device_1 = pairing.get("device_1")
                device_2 = pairing.get("device_2")

                if device_1 is None or device_2 is None:
                    continue

                id_1 = device_1.get("id")
                id_2 = device_2.get("id")

                if id_1 == source_id and id_2 == destination_id:
                    return True
                if id_1 == destination_id and id_2 == source_id:
                    return True

        return False

    def _retrieve_pair(self, source_id: str) -> tuple[CommunicationCode, str]:
        with self._pairings_lock:
            for pairing_id, pairing in self._pairings.items():
                device_1 = pairing.get("device_1")
                device_2 = pairing.get("device_2")

                if device_1 is not None and device_1.get("id") == source_id:
                    if device_2 is None:
                        return CommunicationCode.INCOMPLETE_PAIRING, ""
                    return CommunicationCode.SUCCESS, device_2.get("id", "")

                if device_2 is not None and device_2.get("id") == source_id:
                    if device_1 is None:
                        return CommunicationCode.INCOMPLETE_PAIRING, ""
                    return CommunicationCode.SUCCESS, device_1.get("id", "")
            
        return CommunicationCode.NOT_SUCH_PAIRING, ""


    def _handle_client(self, conn, addr):
        current_pairing_id = None
        current_device_id = None
        buffer = ""
        with (conn):
            logger.debug(f"Connected by {addr}")
            
            while True:
                
                try:
                    data = conn.recv(1024)
                except (ConnectionResetError, OSError) as e:
                    logger.warning(f"Connection error from {addr}: {e}")
                    break
                if not data:
                    break
                
                buffer += data.decode("utf-8")
                
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    
                    if not line.strip():
                        continue
                    try:
                        req = json.loads(line)
                    except json.JSONDecodeError:
                        logger.warning("Invalid JSON")
                        res = Response(status_code=400, payload="invalid_json")
                        conn.sendall((json.dumps(res.__dict__) + "\n").encode("utf-8"))
                        continue

                    message_type = req.get("message_type")
                    
                    allowed_fields = {
                        "handshake": {"message_type", "pairing_id", "device_id", "role"},
                        "communication": {"message_type", "source_id", "payload"},
                    }
                    required_fields = {
                        "handshake": {"message_type", "pairing_id", "device_id", "role"},
                        "communication": {"message_type", "source_id", "payload"},
                    }

                    if message_type not in allowed_fields:
                        logger.warning("Unknown message type")
                        res = Response(status_code=400, payload="unknown_message_type")
                        conn.sendall((json.dumps(res.__dict__) + "\n").encode("utf-8"))
                        continue

                    req_keys = set(req.keys())
                    extra = req_keys - allowed_fields[message_type]
                    missing = required_fields[message_type] - req_keys
                    
                    if extra or missing:
                        detail = []
                        
                        if missing:
                            detail.append(f"missing={sorted(missing)}")
                            
                        if extra:
                            detail.append(f"extra={sorted(extra)}")
                            
                        error_message = "Invalid fields: " + ", ".join(detail)
                        logger.warning(error_message)
                        res = Response(status_code=400, payload=error_message)
                        conn.sendall((json.dumps(res.__dict__) + "\n").encode("utf-8"))
                        continue
                    match message_type:
                        case "handshake":
                            res = Response()
                            message = ""
                            debug_log = False
                            try:
                                pairing_id = req["pairing_id"]
                                device_id = req["device_id"]
                                device_role = req["role"]
                                device_ip = addr[0]
                                device_port = addr[1]

                                success = self._register_device(pairing_id, device_id, device_role, device_ip,
                                                                device_port)
                                
                                if success == ConnectionCode.ERROR:
                                    message = "Could not register device with ID: " + device_id + " and pairing ID: " + pairing_id
                                    res.status_code = 400
                                    
                                elif success == ConnectionCode.NEW_CONNECTION:
                                    message = "Registered " + device_role + " with ID: " + device_id + " and pairing ID: " + pairing_id
                                    res.status_code = 200
                                    
                                elif success == ConnectionCode.RE_CONNECTION:
                                    message = "Welcome back device: " + device_id
                                    res.status_code = 200
                                    debug_log = True
                                    
                            except Exception as e:
                                logger.warning(f"Error during handshake: {e}")
                                res.status_code = 409
                                res.payload = str(e)
                                
                            if message:
                                if res.status_code == 200:
                                    if debug_log:
                                        logger.debug(message)
                                    else:
                                        logger.info(message)
                                else:
                                    logger.warning(message)
                            if message:
                                res.payload = message
                            elif res.payload is None:
                                res.payload = ""
                            output = json.dumps(res.__dict__)
                            conn.sendall((output + "\n").encode("utf-8"))
                            
                            if res.status_code == 200:
                                pairing_id = req["pairing_id"]
                                device_id = req["device_id"]
                                
                                if pairing_id and device_id:
                                    current_pairing_id = pairing_id
                                    current_device_id = device_id
                                    self._register_client(device_id, conn)
                                    
                        case "communication":
                            res = Response()
                            try:
                                source_id = req["source_id"]
                                status, destination_id = self._retrieve_pair(source_id)
                                
                                if status == CommunicationCode.INCOMPLETE_PAIRING:
                                    message = "Paired device to " + source_id + " is not ready"
                                    logger.warning(message)
                                    res.status_code = 409
                                    res.payload = message
                                elif status == CommunicationCode.NOT_SUCH_PAIRING:
                                    message = "Device " + source_id + " is not registered"
                                    logger.warning(message)
                                    res.status_code = 409
                                    res.payload = message
                                else:
                                    dest_conn = self._get_client(destination_id)

                                    if dest_conn is None:
                                        message = "Could not connect to device with ID: " + destination_id
                                        logger.debug(message)
                                        res.status_code = 409
                                        res.payload = message
                                    elif not self._verify_connection(source_id, destination_id):
                                        message = "Connection data is not matching"
                                        logger.warning(message)
                                        res.status_code = 409
                                        res.payload = message
                                    else:
                                        data_package = DataPackage(source_id, req["payload"])
                                        dest_conn.sendall((json.dumps(data_package.__dict__) + "\n").encode("utf-8"))
                                        res.status_code = 200
                                    
                            except KeyError as e:
                                logger.warning("KeyError")
                                res.status_code = 400
                                res.payload = str(e)
                            except Exception as e:
                                logger.warning("Invalid communication request: %s", e, exc_info=True)
                                res.status_code = 400
                                res.payload = f"Invalid communication request: {e}"
                                
                            output = json.dumps(res.__dict__)
                            conn.sendall((output + "\n").encode("utf-8"))
                        case _:
                            logger.warning("Unknown message type")
                            res = Response(status_code=400, payload="unknown_message_type")
                            conn.sendall((json.dumps(res.__dict__) + "\n").encode("utf-8"))

        self._clear_connection(current_pairing_id, current_device_id, conn)


if __name__ == "__main__":
    log_level_name = os.getenv("MP_LOG_LEVEL", "INFO").upper()
    log_level = getattr(logging, log_level_name, logging.INFO)
    logging.basicConfig(level=log_level, format="%(levelname)s %(message)s")

    logger = logging.getLogger("middlepoint")
    logger.info("Starting MiddlePoint Server...")
    logger.info("Listening...")

    host = os.getenv("MP_HOST")
    port_env = os.getenv("MP_PORT")
    port = int(port_env) if port_env else None
    Server(hostname=host, port=port)
