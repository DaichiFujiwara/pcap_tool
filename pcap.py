import csv
import struct
import re
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from datetime import datetime
from scapy.all import PcapReader, Raw

class PcapAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("SOME/IP Payload 抽出ツール")
        self.root.geometry("750x580")
        
        self.targets = []
        self.create_widgets()

    def create_widgets(self):
        # 1. ファイル選択
        file_frame = tk.LabelFrame(self.root, text=" 1. ファイル選択 ", padx=10, pady=10)
        file_frame.pack(fill="x", padx=15, pady=5)
        
        self.pcap_path_var = tk.StringVar()
        tk.Entry(file_frame, textvariable=self.pcap_path_var, width=65).pack(side="left", padx=5)
        tk.Button(file_frame, text="pcap選択", command=self.browse_pcap).pack(side="left", padx=5)

        # 2. 条件入力（10進数指定、Payload基準）
        cond_frame = tk.LabelFrame(self.root, text=" 2. 抽出条件の追加（IDは10進数 / PositionはPayload内基準） ", padx=10, pady=10)
        cond_frame.pack(fill="x", padx=15, pady=5)
        
        tk.Label(cond_frame, text="Service ID (dec):").grid(row=0, column=0, sticky="w", padx=2)
        self.service_id_entry = tk.Entry(cond_frame, width=10)
        self.service_id_entry.insert(0, "17")  # 0x0011
        self.service_id_entry.grid(row=0, column=1, padx=5)
        
        tk.Label(cond_frame, text="Method ID (dec):").grid(row=0, column=2, sticky="w", padx=2)
        self.method_id_entry = tk.Entry(cond_frame, width=10)
        self.method_id_entry.insert(0, "3087") # 0x0C0F
        self.method_id_entry.grid(row=0, column=3, padx=5)
        
        # ※ Payloadの先頭32バイトを見たい場合は 0-31 と直感的に入力できるようになりました
        tk.Label(cond_frame, text="Payload Byte Positions (例: 0-31):").grid(row=0, column=4, sticky="w", padx=2)
        self.positions_entry = tk.Entry(cond_frame, width=15)
        self.positions_entry.insert(0, "0-31")
        self.positions_entry.grid(row=0, column=5, padx=5)
        
        tk.Button(cond_frame, text="条件を追加", command=self.add_condition, bg="#e1e1e1").grid(row=0, column=6, padx=10)

        # 3. リスト表示
        list_frame = tk.LabelFrame(self.root, text=" 現在の検索ターゲット ", padx=10, pady=5)
        list_frame.pack(fill="both", expand=True, padx=15, pady=5)
        
        self.tree = ttk.Treeview(list_frame, columns=("service", "method", "positions"), show="headings", height=5)
        self.tree.heading("service", text="Service ID (dec [hex])")
        self.tree.heading("method", text="Method ID (dec [hex])")
        self.tree.heading("positions", text="Byte Range (Payload Relative)")
        self.tree.column("service", width=150, anchor="center")
        self.tree.column("method", width=150, anchor="center")
        self.tree.column("positions", width=350, anchor="w")
        self.tree.pack(side="left", fill="both", expand=True)
        
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        
        tk.Button(list_frame, text="選択消去", command=self.delete_condition).pack(side="bottom", fill="x", pady=5)

        # 4. 実行
        run_frame = tk.Frame(self.root, pady=10)
        run_frame.pack(fill="x", padx=15)
        
        self.progress_label = tk.Label(run_frame, text="待機中...", fg="blue")
        self.progress_label.pack(side="left", padx=5)
        
        tk.Button(run_frame, text="解析 ＆ CSV出力", command=self.run_analysis, bg="#4CAF50", fg="white", font=("Arial", 11, "bold"), padx=20, pady=5).pack(side="right")

    def browse_pcap(self):
        filename = filedialog.askopenfilename(filetypes=[("pcap files", "*.pcap;*.pcapng"), ("All files", "*.*")])
        if filename:
            self.pcap_path_var.set(filename)

    def parse_positions(self, pos_str):
        pos_str = pos_str.strip()
        match = re.match(r"^(\d+)-(\d+)$", pos_str)
        if match:
            start, end = int(match.group(1)), int(match.group(2))
            if start <= end:
                return list(range(start, end + 1))
        elif "," in pos_str or pos_str.isdigit():
            return [int(p.strip()) for p in pos_str.split(",") if p.strip().isdigit()]
        return []

    def add_condition(self):
        try:
            s_id = int(self.service_id_entry.get().strip())
            m_id = int(self.method_id_entry.get().strip())
            
            pos_str = self.positions_entry.get().strip()
            positions = self.parse_positions(pos_str)
            
            if not positions:
                raise ValueError("Byte Positionの指定形式が正しくありません (例: 0-31)")

            self.targets.append({
                "service_id": s_id,
                "method_id": m_id,
                "byte_positions": positions,
                "raw_pos_str": pos_str
            })
            
            self.tree.insert("", "end", values=(f"{s_id} [0x{s_id:04X}]", f"{m_id} [0x{m_id:04X}]", pos_str))
            
        except Exception as e:
            messagebox.showerror("入力エラー", f"入力値は「10進数の整数」で指定してください。\nエラー: {e}")

    def delete_condition(self):
        selected_item = self.tree.selection()
        if not selected_item:
            return
        for item in selected_item:
            index = self.tree.index(item)
            del self.targets[index]
            self.tree.delete(item)

    def run_analysis(self):
        pcap_file = self.pcap_path_var.get()
        if not pcap_file:
            messagebox.showwarning("警告", "pcapファイルを選択してください。")
            return
        if not self.targets:
            messagebox.showwarning("警告", "抽出条件を最低1つは追加してください。")
            return

        csv_file = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if not csv_file:
            return

        self.progress_label.config(text="解析中...", fg="orange")
        self.root.update()

        results = []
        packet_count = 0
        try:
            with PcapReader(pcap_file) as pcap_reader:
                for packet in pcap_reader:
                    packet_count += 1
                    if packet.haslayer(Raw):
                        payload = bytes(packet[Raw].load)
                        
                        offset = 0
                        payload_len = len(payload)
                        
                        while offset + 16 <= payload_len:
                            msg_id = struct.unpack(">I", payload[offset : offset + 4])[0]
                            service_id = (msg_id >> 16) & 0xFFFF
                            method_id = msg_id & 0xFFFF
                            
                            someip_length = struct.unpack(">I", payload[offset + 4 : offset + 8])[0]
                            msg_total_len = someip_length + 8
                            
                            if someip_length < 8 or (offset + msg_total_len) > payload_len:
                                break
                            
                            # 【修正ポイント】ヘッダの16バイトを除いた、純粋な「Payload（データ本体）」だけを切り出す
                            # SOME/IPヘッダは常に16バイト
                            msg_payload_bytes = payload[offset + 16 : offset + msg_total_len]
                            
                            for target in self.targets:
                                if service_id == target["service_id"] and method_id == target["method_id"]:
                                    
                                    dt = datetime.fromtimestamp(float(packet.time))
                                    timestamp_str = dt.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

                                    # 純粋なPayloadの先頭(0)からの相対位置でバイトを抽出
                                    extracted_hex_list = []
                                    for pos in target["byte_positions"]:
                                        if pos < len(msg_payload_bytes):
                                            extracted_hex_list.append(f"{msg_payload_bytes[pos]:02X}")
                                        else:
                                            extracted_hex_list.append("--")
                                    
                                    extracted_str = " ".join(extracted_hex_list)

                                    results.append({
                                        "Packet_No": packet_count,
                                        "Timestamp": timestamp_str,
                                        "Service_ID_Dec": service_id,
                                        "Service_ID_Hex": f"0x{service_id:04X}",
                                        "Method_ID_Dec": method_id,
                                        "Method_ID_Hex": f"0x{method_id:04X}",
                                        "Byte_Range_Requested": target["raw_pos_str"],
                                        "Extracted_Values_Hex": extracted_str,
                                        "Pure_Payload_Hex": " ".join([f"{b:02X}" for b in msg_payload_bytes])
                                    })
                            
                            offset += msg_total_len

            if results:
                with open(csv_file, mode='w', newline='', encoding='utf-8') as f:
                    writer = csv.DictWriter(f, fieldnames=results[0].keys())
                    writer.writeheader()
                    writer.writerows(results)
                self.progress_label.config(text="完了！", fg="green")
                messagebox.showinfo("成功", f"解析が完了しました！\n{len(results)} 個のSOME/IPメッセージを抽出しました。")
            else:
                self.progress_label.config(text="データなし", fg="red")
                messagebox.showinfo("結果", "条件に一致するSOME/IPメッセージは見つかりませんでした。")

        except Exception as e:
            self.progress_label.config(text="エラー発生", fg="red")
            messagebox.showerror("エラー", f"解析中にエラーが発生しました:\n{e}")

if __name__ == "__main__":
    root = tk.Tk()
    app = PcapAnalyzerApp(root)
    root.mainloop()