from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime


# -----------------------------
# GLOBAL VARIABLES
# -----------------------------

packet_count = 0

protocol_stats = {
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "Other": 0
}

LOG_FILE = "packet_capture_log.txt"


# -----------------------------
# SAVE DATA TO LOG FILE
# -----------------------------

def save_to_log(message):

    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(message + "\n")


# -----------------------------
# ANALYZE PACKETS
# -----------------------------

def analyze_packet(packet):

    global packet_count

    if IP not in packet:
        return

    packet_count += 1

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    packet_info = "\n" + "=" * 65 + "\n"
    packet_info += f"PACKET #{packet_count} CAPTURED\n"
    packet_info += "=" * 65 + "\n"

    packet_info += f"Timestamp        : {current_time}\n"
    packet_info += f"Source IP        : {source_ip}\n"
    packet_info += f"Destination IP   : {destination_ip}\n"

    # TCP PACKET
    if TCP in packet:

        protocol_stats["TCP"] += 1

        packet_info += "Protocol         : TCP\n"
        packet_info += f"Source Port      : {packet[TCP].sport}\n"
        packet_info += f"Destination Port : {packet[TCP].dport}\n"

    # UDP PACKET
    elif UDP in packet:

        protocol_stats["UDP"] += 1

        packet_info += "Protocol         : UDP\n"
        packet_info += f"Source Port      : {packet[UDP].sport}\n"
        packet_info += f"Destination Port : {packet[UDP].dport}\n"

    # ICMP PACKET
    elif ICMP in packet:

        protocol_stats["ICMP"] += 1

        packet_info += "Protocol         : ICMP\n"

    # OTHER PACKET
    else:

        protocol_stats["Other"] += 1

        packet_info += "Protocol         : Other\n"

    packet_info += f"Packet Length    : {len(packet)} bytes\n"
    packet_info += "=" * 65

    print(packet_info)

    save_to_log(packet_info)


# -----------------------------
# CAPTURE PACKETS
# -----------------------------

def capture_packets(packet_filter):

    try:

        packet_limit = int(
            input("\nEnter number of packets to capture: ")
        )

        if packet_limit <= 0:
            print("\nPlease enter a number greater than 0.")
            return

        start_time = datetime.now()

        print("\n" + "=" * 65)
        print("PACKET CAPTURE SESSION STARTED")
        print("=" * 65)

        print(f"Start Time : {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Filter     : {packet_filter.upper()}")
        print(f"Limit      : {packet_limit} packets")

        print("=" * 65)

        sniff(
            filter=packet_filter,
            prn=analyze_packet,
            count=packet_limit,
            store=False
        )

        end_time = datetime.now()

        duration = end_time - start_time

        session_summary = "\n\n" + "=" * 65 + "\n"
        session_summary += "CAPTURE SESSION SUMMARY\n"
        session_summary += "=" * 65 + "\n"

        session_summary += (
            f"Start Time       : "
            f"{start_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        )

        session_summary += (
            f"End Time         : "
            f"{end_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        )

        session_summary += (
            f"Capture Duration : "
            f"{duration}\n"
        )

        session_summary += (
            f"Total Packets    : "
            f"{packet_count}\n"
        )

        session_summary += "\nPROTOCOL STATISTICS\n"

        session_summary += "-" * 65 + "\n"

        session_summary += (
            f"TCP Packets   : {protocol_stats['TCP']}\n"
        )

        session_summary += (
            f"UDP Packets   : {protocol_stats['UDP']}\n"
        )

        session_summary += (
            f"ICMP Packets  : {protocol_stats['ICMP']}\n"
        )

        session_summary += (
            f"Other Packets : {protocol_stats['Other']}\n"
        )

        session_summary += "=" * 65

        print(session_summary)

        save_to_log(session_summary)

        print(
            "\nSession summary saved successfully "
            f"to {LOG_FILE}"
        )

    except ValueError:

        print("\nInvalid input. Please enter a valid number.")

    except KeyboardInterrupt:

        print("\n\nPacket capture stopped by user.")

    except PermissionError:

        print(
            "\nPermission denied. "
            "Please run VS Code as Administrator."
        )

    except Exception as e:

        print(f"\nAn error occurred: {e}")


# -----------------------------
# VIEW STATISTICS
# -----------------------------

def view_statistics():

    print("\n" + "=" * 65)
    print("PROTOCOL STATISTICS")
    print("=" * 65)

    print(f"Total Packets : {packet_count}")

    print("-" * 65)

    print(f"TCP Packets   : {protocol_stats['TCP']}")
    print(f"UDP Packets   : {protocol_stats['UDP']}")
    print(f"ICMP Packets  : {protocol_stats['ICMP']}")
    print(f"Other Packets : {protocol_stats['Other']}")

    print("=" * 65)


# -----------------------------
# RESET STATISTICS
# -----------------------------

def reset_statistics():

    global packet_count

    packet_count = 0

    for protocol in protocol_stats:

        protocol_stats[protocol] = 0

    print("\nStatistics reset successfully!")


# -----------------------------
# MAIN MENU
# -----------------------------

def main():

    # Create a fresh log file
    with open(LOG_FILE, "w", encoding="utf-8") as file:

        file.write("=" * 65 + "\n")
        file.write("NETWORK PACKET ANALYZER - PACKET LOG\n")
        file.write("=" * 65 + "\n")

    while True:

        print("\n" + "=" * 65)
        print("NETWORK PACKET ANALYZER")
        print("=" * 65)

        print("1. Capture All IP Packets")
        print("2. Capture TCP Packets")
        print("3. Capture UDP Packets")
        print("4. Capture ICMP Packets")
        print("5. View Protocol Statistics")
        print("6. Reset Statistics")
        print("7. Exit")

        print("=" * 65)

        choice = input("Enter your choice (1-7): ")

        if choice == "1":

            capture_packets("ip")

        elif choice == "2":

            capture_packets("tcp")

        elif choice == "3":

            capture_packets("udp")

        elif choice == "4":

            capture_packets("icmp")

        elif choice == "5":

            view_statistics()

        elif choice == "6":

            reset_statistics()

        elif choice == "7":

            print("\n" + "=" * 65)
            print("EXITING NETWORK PACKET ANALYZER")
            print("=" * 65)

            print("Thank you for using the tool!")

            break

        else:

            print(
                "\nInvalid choice. "
                "Please select a number from 1 to 7."
            )


# -----------------------------
# START PROGRAM
# -----------------------------

if __name__ == "__main__":
    main()