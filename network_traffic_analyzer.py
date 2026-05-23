# =========================================================
# NETWATCH REAL NETWORK TRAFFIC ANALYZER
# BY KIẾN VĂN
# =========================================================

import sys
import time
from collections import Counter, defaultdict

from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QFrame, QGridLayout, QTabWidget,
    QTableWidget, QTableWidgetItem
)

from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QColor

import pyqtgraph as pg

from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure

from scapy.all import sniff, IP, TCP, UDP
import threading


# =========================================================
# GLOBAL DATA
# =========================================================

packet_history = []
protocol_counter = Counter()
ip_counter = Counter()
anomaly_logs = []

pps_history = []

MAX_PACKETS = 300


# =========================================================
# MAIN WINDOW
# =========================================================

class NetWatch(QWidget):

    def __init__(self):
        super().__init__()

        self.setWindowTitle("NETWATCH - REAL NETWORK TRAFFIC ANALYZER")
        self.setGeometry(50, 30, 1700, 950)

        self.setStyleSheet("""
            QWidget{
                background:#080e16;
                color:#c9e0f0;
                font-family:Consolas;
            }

            QFrame{
                background:#111827;
                border:1px solid #00e5ff;
                border-radius:10px;
            }

            QLabel{
                color:white;
            }

            QTabBar::tab{
                background:#111827;
                color:#00e5ff;
                padding:12px;
                margin:2px;
                border:1px solid #00e5ff;
            }

            QTabBar::tab:selected{
                background:#00e5ff;
                color:black;
            }

            QTableWidget{
                background:#111827;
                border:1px solid #00e5ff;
                gridline-color:#00e5ff;
            }

            QHeaderView::section{
                background:#00e5ff;
                color:black;
                padding:6px;
                border:none;
            }
        """)

        self.init_ui()

        self.timer = QTimer()
        self.timer.timeout.connect(self.refresh_ui)
        self.timer.start(1000)

    # =====================================================
    # UI
    # =====================================================

    def init_ui(self):

        main_layout = QVBoxLayout()

        # HEADER
        header = QHBoxLayout()

        title = QLabel("NETWATCH")
        title.setStyleSheet("""
            font-size:34px;
            font-weight:bold;
            color:#00e5ff;
        """)

        by = QLabel("BY KIẾN VĂN")
        by.setStyleSheet("""
            font-size:18px;
            color:#69ff47;
            font-weight:bold;
        """)

        header.addWidget(title)
        header.addStretch()
        header.addWidget(by)

        main_layout.addLayout(header)

        # STATS
        self.stats_layout = QHBoxLayout()

        self.packet_label = self.create_stat("TOTAL PACKETS", "0", "#00e5ff")
        self.proto_label = self.create_stat("PROTOCOLS", "0", "#69ff47")
        self.anomaly_label = self.create_stat("ANOMALIES", "0", "#ff4444")
        self.ip_label = self.create_stat("UNIQUE IPS", "0", "#ffaa00")

        main_layout.addLayout(self.stats_layout)

        # TABS
        self.tabs = QTabWidget()

        self.create_overview_tab()
        self.create_timeseries_tab()
        self.create_anomalies_tab()
        self.create_packets_tab()

        main_layout.addWidget(self.tabs)

        self.setLayout(main_layout)

    # =====================================================
    # CREATE STAT CARD
    # =====================================================

    def create_stat(self, label, value, color):

        frame = QFrame()

        layout = QVBoxLayout()

        value_label = QLabel(value)
        value_label.setStyleSheet(f"""
            font-size:28px;
            color:{color};
            font-weight:bold;
        """)

        text_label = QLabel(label)
        text_label.setStyleSheet("""
            color:#aaaaaa;
            font-size:12px;
        """)

        layout.addWidget(value_label)
        layout.addWidget(text_label)

        frame.setLayout(layout)

        self.stats_layout.addWidget(frame)

        return value_label

    # =====================================================
    # OVERVIEW TAB
    # =====================================================

    def create_overview_tab(self):

        tab = QWidget()

        layout = QGridLayout()

        # PIE CHART
        self.pie_fig = Figure(facecolor="#111827")
        self.pie_canvas = FigureCanvas(self.pie_fig)

        pie_frame = QFrame()
        pie_layout = QVBoxLayout()

        title1 = QLabel("PROTOCOL MIX")
        title1.setStyleSheet("font-size:18px;color:#00e5ff;font-weight:bold;")

        pie_layout.addWidget(title1)
        pie_layout.addWidget(self.pie_canvas)

        pie_frame.setLayout(pie_layout)

        # BAR CHART
        self.bar_fig = Figure(facecolor="#111827")
        self.bar_canvas = FigureCanvas(self.bar_fig)

        bar_frame = QFrame()
        bar_layout = QVBoxLayout()

        title2 = QLabel("PROTOCOL BREAKDOWN")
        title2.setStyleSheet("font-size:18px;color:#00e5ff;font-weight:bold;")

        bar_layout.addWidget(title2)
        bar_layout.addWidget(self.bar_canvas)

        bar_frame.setLayout(bar_layout)

        # HORIZONTAL BAR
        self.hori_fig = Figure(facecolor="#111827")
        self.hori_canvas = FigureCanvas(self.hori_fig)

        hori_frame = QFrame()
        hori_layout = QVBoxLayout()

        title3 = QLabel("TOP TALKERS")
        title3.setStyleSheet("font-size:18px;color:#00e5ff;font-weight:bold;")

        hori_layout.addWidget(title3)
        hori_layout.addWidget(self.hori_canvas)

        hori_frame.setLayout(hori_layout)

        layout.addWidget(pie_frame, 0, 0)
        layout.addWidget(bar_frame, 0, 1)
        layout.addWidget(hori_frame, 1, 0, 1, 2)

        tab.setLayout(layout)

        self.tabs.addTab(tab, "OVERVIEW")

    # =====================================================
    # TIMESERIES TAB
    # =====================================================

    def create_timeseries_tab(self):

        tab = QWidget()

        layout = QVBoxLayout()

        frame = QFrame()

        frame_layout = QVBoxLayout()

        title = QLabel("PACKETS PER SECOND")
        title.setStyleSheet("""
            font-size:18px;
            color:#00e5ff;
            font-weight:bold;
        """)

        frame_layout.addWidget(title)

        self.graph = pg.PlotWidget()
        self.graph.setBackground("#111827")
        self.graph.showGrid(x=True, y=True)

        self.graph.getAxis('left').setTextPen('white')
        self.graph.getAxis('bottom').setTextPen('white')

        frame_layout.addWidget(self.graph)

        frame.setLayout(frame_layout)

        layout.addWidget(frame)

        tab.setLayout(layout)

        self.tabs.addTab(tab, "TIMESERIES")

    # =====================================================
    # ANOMALIES TAB
    # =====================================================

    def create_anomalies_tab(self):

        tab = QWidget()

        layout = QVBoxLayout()

        title = QLabel("DETECTED ANOMALIES")
        title.setStyleSheet("""
            font-size:20px;
            color:#ff4444;
            font-weight:bold;
        """)

        layout.addWidget(title)

        self.anomaly_table = QTableWidget()
        self.anomaly_table.setColumnCount(5)

        self.anomaly_table.setHorizontalHeaderLabels([
            "TIME",
            "TYPE",
            "SOURCE IP",
            "DESTINATION",
            "DETAIL"
        ])

        layout.addWidget(self.anomaly_table)

        tab.setLayout(layout)

        self.tabs.addTab(tab, "ANOMALIES")

    # =====================================================
    # PACKETS TAB
    # =====================================================

    def create_packets_tab(self):

        tab = QWidget()

        layout = QVBoxLayout()

        title = QLabel("RAW PACKET LOG")
        title.setStyleSheet("""
            font-size:20px;
            color:#00e5ff;
            font-weight:bold;
        """)

        layout.addWidget(title)

        self.packet_table = QTableWidget()
        self.packet_table.setColumnCount(6)

        self.packet_table.setHorizontalHeaderLabels([
            "TIME",
            "SRC",
            "DST",
            "PROTO",
            "PORT",
            "SIZE"
        ])

        layout.addWidget(self.packet_table)

        tab.setLayout(layout)

        self.tabs.addTab(tab, "PACKETS")

    # =====================================================
    # REFRESH UI
    # =====================================================

    def refresh_ui(self):

        # STATS
        self.packet_label.setText(str(len(packet_history)))
        self.proto_label.setText(str(len(protocol_counter)))
        self.anomaly_label.setText(str(len(anomaly_logs)))

        unique_ips = set()

        for p in packet_history:
            unique_ips.add(p["src"])
            unique_ips.add(p["dst"])

        self.ip_label.setText(str(len(unique_ips)))

        # UPDATE PACKET TABLE
        self.packet_table.setRowCount(len(packet_history))

        for row, p in enumerate(reversed(packet_history)):

            values = [
                p["time"],
                p["src"],
                p["dst"],
                p["proto"],
                str(p["port"]),
                str(p["size"])
            ]

            for col, val in enumerate(values):

                item = QTableWidgetItem(val)

                if col == 3:
                    if val == "TCP":
                        item.setForeground(QColor("#00e5ff"))
                    elif val == "UDP":
                        item.setForeground(QColor("#69ff47"))

                self.packet_table.setItem(row, col, item)

        # UPDATE ANOMALY TABLE
        self.anomaly_table.setRowCount(len(anomaly_logs))

        for row, a in enumerate(reversed(anomaly_logs)):

            for col, val in enumerate(a):

                item = QTableWidgetItem(str(val))

                if col == 1:
                    item.setForeground(QColor("#ff4444"))

                self.anomaly_table.setItem(row, col, item)

        # UPDATE GRAPH
        self.graph.clear()

        if len(pps_history) > 0:

            x = list(range(len(pps_history)))
            y = pps_history

            pen = pg.mkPen(color="#00e5ff", width=3)

            self.graph.plot(x, y, pen=pen)

        # UPDATE PIE
        self.update_charts()

    # =====================================================
    # CHARTS
    # =====================================================

    def update_charts(self):

        # PIE
        self.pie_fig.clear()

        ax = self.pie_fig.add_subplot(111)

        ax.set_facecolor("#111827")

        labels = list(protocol_counter.keys())
        sizes = list(protocol_counter.values())

        colors = [
            "#00e5ff",
            "#69ff47",
            "#ffaa00",
            "#ff4081",
            "#9c27b0",
            "#ffffff"
        ]

        if len(sizes) > 0:
            ax.pie(
                sizes,
                labels=labels,
                colors=colors[:len(labels)],
                autopct='%1.1f%%',
                textprops={'color': 'white'}
            )

        self.pie_canvas.draw()

        # BAR
        self.bar_fig.clear()

        ax2 = self.bar_fig.add_subplot(111)

        ax2.set_facecolor("#111827")

        if len(labels) > 0:
            ax2.bar(
                labels,
                sizes,
                color=colors[:len(labels)]
            )

        ax2.tick_params(colors='white')

        for s in ax2.spines.values():
            s.set_color("white")

        self.bar_canvas.draw()

        # HORIZONTAL
        self.hori_fig.clear()

        ax3 = self.hori_fig.add_subplot(111)

        ax3.set_facecolor("#111827")

        top_ips = ip_counter.most_common(5)

        ips = [x[0] for x in top_ips]
        counts = [x[1] for x in top_ips]

        if len(ips) > 0:
            ax3.barh(
                ips,
                counts,
                color="#00e5ff"
            )

        ax3.tick_params(colors='white')

        for s in ax3.spines.values():
            s.set_color("white")

        self.hori_canvas.draw()


# =========================================================
# PACKET ANALYZER
# =========================================================

packet_counter_per_sec = defaultdict(int)

def process_packet(packet):

    try:

        if IP not in packet:
            return

        src = packet[IP].src
        dst = packet[IP].dst

        proto = "OTHER"
        port = 0

        if TCP in packet:
            proto = "TCP"
            port = packet[TCP].dport

        elif UDP in packet:
            proto = "UDP"
            port = packet[UDP].dport

        size = len(packet)

        now = time.strftime("%H:%M:%S")

        packet_data = {
            "time": now,
            "src": src,
            "dst": dst,
            "proto": proto,
            "port": port,
            "size": size
        }

        packet_history.append(packet_data)

        if len(packet_history) > MAX_PACKETS:
            packet_history.pop(0)

        protocol_counter[proto] += 1
        ip_counter[src] += 1

        # PACKETS PER SECOND
        sec = int(time.time())

        packet_counter_per_sec[sec] += 1

        # DDoS DETECTION
        if packet_counter_per_sec[sec] > 200:

            anomaly_logs.append([
                now,
                "DDoS",
                src,
                dst,
                f"PPS > 200"
            ])

        # PORT SCAN DETECTION
        if port < 100 and proto == "TCP":

            anomaly_logs.append([
                now,
                "Port Scan",
                src,
                dst,
                f"Target Port {port}"
            ])

    except:
        pass


# =========================================================
# TRAFFIC MONITOR THREAD
# =========================================================

def start_sniffing():

    sniff(
        prn=process_packet,
        store=False
    )


# =========================================================
# PPS THREAD
# =========================================================

def pps_monitor():

    while True:

        current = int(time.time())

        pps = packet_counter_per_sec[current]

        pps_history.append(pps)

        if len(pps_history) > 100:
            pps_history.pop(0)

        time.sleep(1)


# =========================================================
# MAIN
# =========================================================

if __name__ == "__main__":

    sniff_thread = threading.Thread(target=start_sniffing, daemon=True)
    sniff_thread.start()

    pps_thread = threading.Thread(target=pps_monitor, daemon=True)
    pps_thread.start()

    app = QApplication(sys.argv)

    window = NetWatch()
    window.show()

    sys.exit(app.exec_())