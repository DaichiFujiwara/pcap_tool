import csv
import struct
import re
import json
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from datetime import datetime
import openpyxl
from scapy.all import PcapReader, Raw

CONFIG_FILE = "settings.json"

class PcapAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("SOME/IP Payload 抽出 & 解析ツール")
        self.root.geometry("900x750")
        
        self.targets = []
        self.api_data = {}      # 全APIデータマッピング
        self.excel_path = ""
        
        self.load_settings()
        self.create_widgets()
        
        if self.api_data:
            self.update_combobox_list()

    def load_settings(self):
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                    config = json.load(f)
                    path = config.get("excel_path", "")
                    if path and os.path.exists(path):
                        self.excel_path = path
                        self.parse_excel(path)
            except Exception:
                pass

    def parse_excel(self, path):
        try:
            wb = openpyxl.load_workbook(path, data_only=True)
            if '1.1 AASP_ALL' not in wb.sheetnames:
                raise ValueError("シート '1.1 AASP_ALL' が見つかりません。")
            
            sheet = wb['1.1 AASP_ALL']
            self.api_data = {}
            
            for row in range(7, sheet.max_row + 1):
                api_cell = sheet.cell(row=row, column=2)     # B列: API名
                service_cell = sheet.cell(row=row, column=10) # J列: ServiceID
                method_cell = sheet.cell(row=row, column=15)  # O列: MethodID
                pos_cell = sheet.cell(row=row, column=17)     # Q列: ByteRange
                
                if api_cell.value is None or pos_cell.value is None:
                    continue
                
                # 【改善】取り消し線判定（セル全体に適用されているものと判定）
                if api_cell.font.strikethrough or pos_cell.font.strikethrough:
                    continue # 取り消し線があればこの行全体を無視
                
                api_name = str(api_cell.value).strip()
                
                # 【改善】Q列の先頭行のみを取得
                # 改行コードで分割し、最初の要素（先頭行）だけを抽出
                raw_pos_value = str(pos_cell.value).strip()
                first_line_pos = raw_pos_value.split('\n')[0].strip()
                
                try:
                    service_id = int(float(service_cell.value))
                    method_id = int(float(method_cell.value))
                    
                    self.api_data[api_name] = {
                        "service": service_id,
                        "method": method_id,
                        "pos": first_line_pos # 抽出した先頭行の値を格納
                    }
                except (ValueError, TypeError):
                    continue
                    
        except Exception as e:
            messagebox.showerror("Excel解析エラー", f"通信仕様書の解析に失敗しました:\n{e}")

    def create_widgets(self):
        # 1. 仕様書設定エリア
        file_frame = tk.LabelFrame(self.root, text=" 1. 通信仕様書 (Excel) の設定 ", padx=10, pady=8)
        file_frame.pack(fill="x", padx=15, pady=5)
        
        self.path_label = tk.Label(file_frame, text=self.excel_path or "仕様書エクセルが未選択です", fg="gray" if not self.excel_path else "green", wraplength=600, justify="left")
        self.path_label.pack(side="left", padx=5, fill="x", expand=True)
        
        tk.Button(file_frame, text="仕様書を選択/更新", command=self.change_excel, bg="#2196F3", fg="white").pack(side="right", padx=5)

        # 2. 条件入力エリア
        cond_frame = tk.LabelFrame(self.root, text=" 2. 抽出条件の指定 ", padx=10, pady=10)
        cond_frame.pack(fill="x", padx=15, pady=5)
        
        tk.Label(cond_frame, text="API名検索 (文字入力で候補を絞り込み):").grid(row=0, column=0, sticky="w", columnspan=2)
        
        self.api_combobox = ttk.Combobox(cond_frame, width=50)
        self.api_combobox.grid(row=1, column=0, columnspan=4, pady=5, padx=5, sticky="w")
        self.api_combobox.bind("<<ComboboxSelected>>", self.on_api_selected)
        self.api_combobox.bind("<KeyRelease>", self.on_key_release) 

        # 自動入力フィールド
        tk.Label(cond_frame, text="Service ID (dec):").grid(row=2, column=0, sticky="w", padx=2, pady=5)
        self.service_id_entry = tk.Entry(cond_frame, width=12)
        self.service_id_entry.grid(row=2, column=1, padx=5, pady=5, sticky="w")
        
        tk.Label(cond_frame, text="Method ID (dec):").grid(row=2, column=2, sticky="w", padx=2, pady=5)
        self.method_id_entry = tk.Entry(cond_frame, width=12)
        self.method_id_entry.grid(row=2, column=3, padx=5, pady=5, sticky="w")
        
        tk.Label(cond_frame, text="Payload Byte Range:").grid(row=2, column=4, sticky="w", padx=2, pady=5)
        self.positions_entry = tk.Entry(cond_frame, width=12)
        self.positions_entry.grid(row=2, column=5, padx=5, pady=5, sticky="w")
        
        tk.Button(cond_frame, text="ターゲットに追加", command=self.add_condition, bg="#4CAF50", fg="white", font=("Arial", 10, "bold"), width=15).grid(row=2, column=6, padx=15, pady=5)

        # 3. リスト表示エリア
        list_frame = tk.LabelFrame(self.root, text=" 現在の検索ターゲット一覧 ", padx=10, pady=5)
        list_frame.pack(fill="both", expand=True, padx=15, pady=5)
        
        self.tree = ttk.Treeview(list_frame, columns=("label", "service", "method", "positions"), show="headings", height=8)
        self.tree.heading("label", text="API名 (Label)")
        self.tree.heading("service", text="Service ID (dec [hex])")
        self.tree.heading("method", text="Method ID (dec [hex])")
        self.tree.heading("positions", text="Byte Range (Payload)")
        
        self.tree.column("label", width=250, anchor="w")
        self.tree.column("service", width=130, anchor="center")
        self.tree.column("method", width=130, anchor="center")
        self.tree.column("positions", width=150, anchor="center")
        self.tree.pack(side="left", fill="both", expand=True)
        
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        
        tk.Button(list_frame, text="選択した条件を消去", command=self.delete_condition, bg="#f44336", fg="white").pack(side="bottom", fill="x", pady=5)

        # 4. 実行ファイル選択・実行エリア
        run_frame = tk.LabelFrame(self.root, text=" 3. 解析実行 ", padx=10, pady=10)
        run_frame.pack(fill="x", padx=15, pady=10)
        
        self.pcap_path_var = tk.StringVar()
        tk.Entry(run_frame, textvariable=self.pcap_path_var, width=65).pack(side="left", padx=5)
        tk.Button(run_frame, text="pcapファイル選択", command=self.browse_pcap).pack(side="left", padx=5)
        
        tk.Button(run_frame, text="解析 ＆ CSV出力", command=self.run_analysis, bg="#E91E63", fg="white", font=("Arial", 11, "bold"), padx=20, pady=5).pack(side="right", padx=5)
        
        self.progress_label = tk.Label(self.root, text="待機中...", fg="blue", font=("Arial", 10, "bold"))
        self.progress_label.pack(anchor="w", padx=20, pady=5)

    def update_combobox_list(self):
        self.api_combobox['values'] = list(self.api_data.keys())

    def on_key_release(self, event):
        if event.keysym in ["Up", "Down", "Left", "Right", "Return", "Escape", "Shift_L", "Shift_R", "Control_L", "Control_R"]:
            return
            
        value = event.widget.get().strip().lower()
        if value == '':
            event.widget['values'] = list(self.api_data.keys())
        else:
            matched_data = [key for key in self.api_data.keys() if value in key.lower()]
            event.widget['values'] = matched_data

    def on_api_selected(self, event):
        api = self.api_combobox.get()
        data = self.api_data.get(api)
        if data:
            self.service_id_entry.delete(0, 'end'); self.service_id_entry.insert(0, data["service"])
            self.method_id_entry.delete(0, 'end'); self.method_id_entry.insert(0, data["method"])
            self.positions_entry.delete(0, 'end'); self.positions_entry.insert(0, data["pos"])

    def change_excel(self):
        path = filedialog.askopenfilename(filetypes=[("Excel files", "*.xlsx")])
        if path:
            self.excel_path = path
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump({"excel_path": path}, f)
            self.parse_excel(path)
            self.update_combobox_list()
            self.path_label.config(text=path, fg="green")
            messagebox.showinfo("完了", "通信仕様書のロードが完了しました。")

    def browse_pcap(self):
        filename = filedialog.askopenfilename(filetypes=[("pcap files", "*.pcap;*.pcapng"), ("All files", "*.*")])
        if filename:
            self.pcap_path_var.set(filename)

    def parse_positions(self, pos_str):
        # Q列の値をそのまま入れるため、"0\n31-0" のような改行文字列から範囲（31-0など）を抽出してパースできるように拡張
        pos_str = pos_str.strip()
        
        # もし改行が含まれる場合は、レンジ表記(ハイフンあり)が含まれる行を優先的に探す
        if "\n" in pos_str:
            lines = [l.strip() for l in pos_str.split("\n") if l.strip()]
            for line in lines:
                if "-" in line:
                    pos_str = line
                    break
            else:
                pos_str = lines[-1] # 見つからなければ最後の要素

        # 31-0 などの表記を逆転ソートしてパース
        match = re.search(r"(\d+)-(\d+)", pos_str)
        if match:
            b1, b2 = sorted([int(match.group(1)), int(match.group(2))])
            # もし仕様書のビット値（31-0など）のままであれば、ここでバイト（0-3）に変換
            if b2 > 64:  # 簡易判定：値が大きければビット値とみなしてバイトに換算
                return list(range(b1 // 8, (b2 // 8) + 1))
            return list(range(b1, b2 + 1))
            
        elif "," in pos_str or pos_str.isdigit():
            return [int(p.strip()) for p in pos_str.split(",") if p.strip().isdigit()]
        return []

    def add_condition(self):
        try:
            s_id = int(self.service_id_entry.get().strip())
            m_id = int(self.method_id_entry.get().strip())
            pos_str = self.positions_entry.get().strip()
            positions = self.parse_positions(pos_str)
            
            label_str = self.api_combobox.get().strip() or f"Signal_{s_id}_{m_id}"
            
            if not positions:
                raise ValueError("Byte Positionのパースに失敗しました。")

            self.targets.append({
                "label": label_str,
                "service_id": s_id,
                "method_id": m_id,
                "byte_positions": positions,
                "raw_pos_str": pos_str.replace('\n', ' ') # 画面表示用に改行をスペースへ
            })
            
            self.tree.insert("", "end", values=(label_str, f"{s_id} [0x{s_id:04X}]", f"{m_id} [0x{m_id:04X}]", pos_str.replace('\n', ' ')))
            
        except Exception as e:
            messagebox.showerror("入力エラー", f"正しく数値を指定してください。\nエラー: {e}")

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
        if not pcap_file or not self.targets:
            messagebox.showwarning("警告", "pcapファイルと抽出条件をそれぞれ指定してください。")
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
                            
                            msg_payload_bytes = payload[offset + 16 : offset + msg_total_len]
                            
                            for target in self.targets:
                                if service_id == target["service_id"] and method_id == target["method_id"]:
                                    dt = datetime.fromtimestamp(float(packet.time))
                                    timestamp_str = dt.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

                                    extracted_hex_list = []
                                    for pos in target["byte_positions"]:
                                        if pos < len(msg_payload_bytes):
                                            extracted_hex_list.append(f"{msg_payload_bytes[pos]:02X}")
                                        else:
                                            extracted_hex_list.append("--")
                                    
                                    results.append({
                                        "Packet_No": packet_count,
                                        "Timestamp": timestamp_str,
                                        "API_Label": target["label"],
                                        "Service_ID_Dec": service_id,
                                        "Service_ID_Hex": f"0x{service_id:04X}",
                                        "Method_ID_Dec": method_id,
                                        "Method_ID_Hex": f"0x{method_id:04X}",
                                        "Byte_Range": target["raw_pos_str"],
                                        "Extracted_Values_Hex": " ".join(extracted_hex_list),
                                        "Pure_Payload_Hex": " ".join([f"{b:02X}" for b in msg_payload_bytes])
                                    })
                            
                            offset += msg_total_len

            if results:
                with open(csv_file, mode='w', newline='', encoding='utf-8') as f:
                    writer = csv.DictWriter(f, fieldnames=results[0].keys())
                    writer.writeheader()
                    writer.writerows(results)
                self.progress_label.config(text="完了！", fg="green")
                messagebox.showinfo("成功", f"解析完了！\n{len(results)} 件をCSVへ出力しました。")
            else:
                self.progress_label.config(text="該当データなし", fg="red")
                messagebox.showinfo("結果", "条件に合致するSOME/IPパケットが見つかりませんでした。")

        except Exception as e:
            self.progress_label.config(text="エラー発生", fg="red")
            messagebox.showerror("エラー", f"解析中に致命的なエラーが発生しました:\n{e}")

if __name__ == "__main__":
    root = tk.Tk()
    app = PcapAnalyzerApp(root)
    root.mainloop()
