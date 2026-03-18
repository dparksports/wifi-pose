#!/usr/bin/env python3
"""
CSI-based Human Activity Detector (Template)
============================================
This script implements a 7-second sliding window buffer to detect human activities
(like walking, sitting, falling) using Wi-Fi Channel State Information (CSI).

Since raw CSI data requires specialized firmware (e.g., Nexmon, ESP32 CSI tool,
or Intel 5300), this script provides the production-ready structure:
1. A UDP socket listener to receive real-time CSI data from the Wi-Fi chip.
2. A sliding window buffer that collects 7 seconds of data.
3. Processing and inference triggers at a specific stride (e.g., 1 second).
"""

import argparse
import socket
import struct
import time
import threading
import numpy as np
from collections import deque

class CSISlidingWindowProcessor:
    def __init__(self, sampling_rate=100, window_sec=7, stride_sec=1):
        self.sampling_rate = sampling_rate
        self.window_sec = window_sec
        self.stride_sec = stride_sec
        
        # Calculate how many samples fit in our window
        self.window_size_samples = int(self.window_sec * self.sampling_rate)
        # Calculate how many samples we need before we process the next frame
        self.stride_samples = int(self.stride_sec * self.sampling_rate)
        
        # deque automatically pushes old data out when it hits maxlen
        self.csi_buffer = deque(maxlen=self.window_size_samples)
        self.samples_since_last_process = 0
        
        # Set up a lock for thread safety if using background processing
        self.process_lock = threading.Lock()

    def on_csi_packet_received(self, csi_packet_data):
        """
        Called every time a new CSI frame is received from the network socket.
        """
        self.csi_buffer.append(csi_packet_data)
        self.samples_since_last_process += 1
        
        # Check if buffer is full (we have 7 seconds of data)
        # AND we have advanced by our stride (1 second)
        if (len(self.csi_buffer) == self.window_size_samples and 
            self.samples_since_last_process >= self.stride_samples):
            
            # Reset stride counter
            self.samples_since_last_process = 0
            
            # Copy buffer to a NumPy array for processing
            # Expected shape: (700, subcarriers, antennas)
            frame_data = np.array(self.csi_buffer)
            
            # Offload processing to a background thread to prevent dropping packets
            if not self.process_lock.locked():
                threading.Thread(target=self.process_7_second_frame, args=(frame_data,)).start()

    def process_7_second_frame(self, frame_data: np.ndarray):
        """
        Process the 7-second time-series tensor.
        """
        with self.process_lock:
            # 1. Preprocessing (e.g., Phase Sanitization, Hampel filtering)
            clean_frame = self._filter_noise(frame_data)
            
            # 2. Feature Extraction / ML Inference
            activity = self._run_inference(clean_frame)
            
            print(f"[{time.strftime('%H:%M:%S')}] Analyzed 7-second frame. Detected Activity: {activity}")

    def _filter_noise(self, data):
        """
        Placeholder for CSI noise filtering.
        Real implementations typically use Butterworth low-pass filters or PCA.
        """
        return data

    def _run_inference(self, data):
        """
        Placeholder for machine learning classification.
        Real implementations would pass 'data' to a PyTorch or TensorFlow model 
        (e.g., model.predict(data)).
        """
        # A mock heuristic to simulate activity detection
        # e.g., if variance is high, maybe someone is walking
        variance = np.var(data)
        if variance > 10.0:
            return "Walking / High Movement"
        elif variance > 2.0:
            return "Sitting / Standing"
        else:
            return "Empty Room / No Movement"


def start_udp_listener(port, processor):
    """
    Listens for incoming UDP packets containing CSI data.
    Most extracting tools (like Nexmon or ESP32) broadcast CSI via UDP.
    """
    print(f"Starting UDP listener for CSI data on port {port}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    
    try:
        while True:
            data, addr = sock.recvfrom(4096)
            
            # Parsing the raw bytes into a Python list or numpy array depends entirely 
            # on the hardware (ESP32 vs Nexmon vs Intel 5300).
            # This is a mocked parser assuming 64 floats (256 bytes) per packet:
            try:
                # If packet matches expected size
                if len(data) >= 256:
                    # Unpack bytes into floats (e.g., 64 subcarriers)
                    csi_values = struct.unpack('64f', data[:256])
                    processor.on_csi_packet_received(csi_values)
                else:
                    # For demo purposes when sending raw text packets via netcat
                    # Generate some dummy data based on packet arrival to simulate
                    dummy_csi = np.random.normal(0, 1, 64)
                    processor.on_csi_packet_received(dummy_csi)
            except struct.error:
                pass
                
    except KeyboardInterrupt:
        print("\nStopping listener...")
    finally:
        sock.close()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Real-time CSI Activity Detector")
    parser.add_argument("--port", type=int, default=5500, help="UDP port to listen for CSI data")
    parser.add_argument("--samplerate", type=int, default=100, help="Expected packets per second")
    parser.add_argument("--window", type=float, default=7.0, help="Window size in seconds")
    parser.add_argument("--stride", type=float, default=1.0, help="Processing stride in seconds")
    args = parser.parse_args()

    processor = CSISlidingWindowProcessor(
        sampling_rate=args.samplerate,
        window_sec=args.window,
        stride_sec=args.stride
    )
    
    start_udp_listener(args.port, processor)
