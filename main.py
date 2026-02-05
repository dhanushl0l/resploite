import socket
import time
import math
import datetime

TARGET_IP = "127.0.0.1"
TARGET_PORT = 60005

# ----------------- helpers -----------------

def nmea_checksum(data: str) -> str:
    c = 0
    for ch in data:
        c ^= ord(ch)
    return f"{c:02X}"

def tag_checksum(tag: str) -> str:
    c = 0
    for ch in tag:
        c ^= ord(ch)
    return f"{c:02X}"

def emit(sock, tag: str, body: str):
    tag_block = f"\\{tag}*{tag_checksum(tag)}\\"
    sentence = f"${body}*{nmea_checksum(body)}"
    msg = f"{tag_block} {sentence}\r\n"
    sock.sendto(msg.encode(), (TARGET_IP, TARGET_PORT))
    print(msg.strip())

def coord(val, lon=False):
    d = int(abs(val))
    m = (abs(val) - d) * 60
    return f"{d:03d}{m:07.4f}" if lon else f"{d:02d}{m:07.4f}"

# ----------------- ship state -----------------

class ShipState:
    def __init__(self):
        self.lat = 8.6927
        self.lon = 76.7219
        self.sog = 12.0     # knots
        self.cog = 90.0     # degrees
        self.hdg = 92.0     # gyro
        self.stw = 11.5     # speed through water
        self.wind_angle = 45.0
        self.wind_speed = 18.0
        self.depth = 32.5
        self.sats = 11
        self.hdop = 0.8

    def step(self, dt):
        r = math.radians(self.cog)
        d_nm = self.sog * dt / 3600.0
        self.lat += (d_nm * math.cos(r)) / 60.0
        self.lon += (d_nm * math.sin(r)) / (60.0 * math.cos(math.radians(self.lat)))
        self.cog = (self.cog + 0.1) % 360
        self.hdg = (self.hdg + 0.1) % 360

# ----------------- main loop -----------------

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ship = ShipState()

    counter = 1
    last_gsv = 0

    print("Internal ship NMEA sender → 127.0.0.1:60005")

    while True:
        now = datetime.datetime.utcnow()
        t = now.strftime("%H%M%S")
        d = now.strftime("%d%m%y")

        ship.step(1.0)

        # --- GNSS ---
        emit(sock, f"s:GNSS1,c:{counter}", 
             f"GNRMC,{t},A,{coord(ship.lat)},N,{coord(ship.lon,True)},E,"
             f"{ship.sog:.1f},{ship.cog:.1f},{d},0.0,W,A")
        counter += 1

        emit(sock, f"s:GNSS1,c:{counter}",
             f"GNGGA,{t},{coord(ship.lat)},N,{coord(ship.lon,True)},E,"
             f"1,{ship.sats:02d},{ship.hdop:.1f},15.0,M,0.0,M,,")
        counter += 1

        emit(sock, f"s:GNSS1,c:{counter}",
             f"GNGSA,A,3,04,05,09,12,24,25,29,,,,,"
             f"{ship.hdop*1.2:.1f},{ship.hdop:.1f},{ship.hdop*0.8:.1f}")
        counter += 1

        # --- Gyro ---
        emit(sock, f"s:GYRO1,c:{counter}",
             f"HEHDT,{ship.hdg:.1f},T")
        counter += 1

        # --- Speed log ---
        emit(sock, f"s:LOG1,c:{counter}",
             f"IIVHW,,T,{ship.hdg:.1f},M,{ship.stw:.1f},N,{ship.stw*1.852:.1f},K")
        counter += 1

        # --- Wind ---
        emit(sock, f"s:WIND1,c:{counter}",
             f"IIMWV,{ship.wind_angle:.1f},R,{ship.wind_speed:.1f},N,A")
        counter += 1

        # --- Depth ---
        emit(sock, f"s:DPT1,c:{counter}",
             f"IIDPT,{ship.depth:.1f},0.0")
        counter += 1

        # --- Time ---
        emit(sock, f"s:TIME1,c:{counter}",
             f"GPZDA,{t},{now.day:02d},{now.month:02d},{now.year},00,00")
        counter += 1

        # --- Satellites (slow) ---
        if time.time() - last_gsv > 5:
            last_gsv = time.time()
            emit(sock, f"s:GNSS1,c:{counter}",
                 "GNGSV,2,1,11,04,60,123,42,05,50,067,40,09,45,301,38,12,30,210,35")
            counter += 1
            emit(sock, f"s:GNSS1,c:{counter}",
                 "GNGSV,2,2,11,24,20,145,33,25,15,178,30,29,10,310,28")
            counter += 1

        time.sleep(1)

if __name__ == "__main__":
    main()
