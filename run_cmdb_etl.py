import pandas as pd
import numpy as np
import os

def clean_str(val):
    if pd.isna(val):
        return ""
    return str(val).strip()

def run_cmdb_etl():
    print("=== 開始進行中央雲 CMDB ETL 轉換流程 ===")
    
    # 定義檔案路徑
    scan_file = "/workspace/knowledge/掃描結果清單.csv"
    unscanned_file = "/workspace/knowledge/IP清單有資料，未檢測IP資料.csv"
    cable_file = "/workspace/knowledge/線路清查_中央雲.csv"
    sbom_file = "/workspace/knowledge/A0108施工通報_SBOM表_第3方套件清單.csv"
    fw_rules_file = "/workspace/knowledge/防火牆規則清單_中央雲.csv"
    
    # 載入 CSV 數據
    df_scan = pd.read_csv(scan_file) if os.path.exists(scan_file) else pd.DataFrame()
    df_unscanned = pd.read_csv(unscanned_file) if os.path.exists(unscanned_file) else pd.DataFrame()
    df_cable = pd.read_csv(cable_file) if os.path.exists(cable_file) else pd.DataFrame()
    df_sbom = pd.read_csv(sbom_file, header=1) if os.path.exists(sbom_file) else pd.DataFrame()
    df_fw = pd.read_csv(fw_rules_file) if os.path.exists(fw_rules_file) else pd.DataFrame()
    
    # ----------------------------------------------------
    # 1. 建立核心設備 IP 對照 Hostname 字典 (依據結案報告標準富化數據)
    # ----------------------------------------------------
    ip_to_name_map = {}
    
    # 自動產生北區高階與中階實體伺服器對照 (10.105.3.x)
    for i in range(1, 9):
        ip_to_name_map[f"10.105.3.{i}"] = f"CLNO-HIGHESX0{i}"
    for i in range(13, 21):
        idx = i - 12
        ip_to_name_map[f"10.105.3.{i}"] = f"CLNO-MIDESX0{idx}"
        
    # 其他核心虛擬主機、負載平衡器(LTM)與防火牆(FW) IP
    ip_to_name_map.update({
        "10.105.3.21": "CLNO-INVDIESX01", "10.105.3.22": "CLNO-INVDIESX02", "10.105.3.23": "CLNO-EXVDIESX01",
        "10.105.3.33": "TPE-CS", "10.119.3.33": "PL-CS", "10.125.3.33": "TC-CS", "10.145.3.33": "TN-CS",
        "10.105.3.28": "TPE-VCSA", "10.105.3.38": "TPE-VDI-VCSA",
        "10.105.3.249": "CLNO-FW01", "10.105.3.250": "CLNO-FW02",
        "10.105.1.3": "CLNO-LTM01", "10.105.1.4": "CLNO-LTM02", "10.105.1.5": "CLNO-GTM01"
    })
    
    # 從未檢測的IP清單補全
    for _, row in df_unscanned.iterrows():
        ip = clean_str(row.get("IP"))
        name = clean_str(row.get("名稱"))
        if ip and name and ip not in ip_to_name_map:
            ip_to_name_map[ip] = name

    # 交換器與防火牆名稱正規化對照表
    name_standardizer = {
        "CLNO_DNS01": "CLNO-DNS01", "CLNO_LTM01": "CLNO-LTM01", "CLNO_LTM02": "CLNO-LTM02",
        "firepower(01)": "CLNO-FW01", "firepower(02)": "CLNO-FW02",
        "CLNO_OAMSW01": "CLNO-OAMSW01", "CLNO_OAMSW02": "CLNO-OAMSW02",
        "CLNO_CRSW01": "CLNO-CRSW01", "CLNO_CRSW02": "CLNO-CRSW02",
        "CLNO_STORAGE01": "CLNO-STORAGE01"
    }

    def std_device_name(name):
        name_clean = clean_str(name)
        if name_clean in name_standardizer:
            return name_standardizer[name_clean]
        if name_clean.startswith("CLNO_"):
            return name_clean.replace("CLNO_", "CLNO-")
        return name_clean

    # ----------------------------------------------------
    # ETL 階段一： 產製「配置項資產主表 (Inventory)」
    # ----------------------------------------------------
    ci_inventory = []
    seen_ips = set()
    seen_ci_names = set()
    
    # A. 處理主掃描資產
    for _, row in df_scan.iterrows():
        ip = clean_str(row.get("IP"))
        mac = clean_str(row.get("MAC 位址"))
        raw_name = clean_str(row.get("名稱"))
        mfr = clean_str(row.get("製造商"))
        subnet = clean_str(row.get("網段"))
        purpose = clean_str(row.get("區域/用途"))
        
        if not ip or ip in seen_ips:
            continue
        seen_ips.add(ip)
        
        # IP 名稱富化
        name = ip_to_name_map.get(ip, raw_name)
        if name == ip or name == "":
            name = f"HOST-{ip.replace('.', '-')}"
        name = std_device_name(name)
        seen_ci_names.add(name)
        
        # 基於製造商與Hostname智慧分類 CI Class
        ci_class = "cmdb_ci_hardware"
        mfr_lower = mfr.lower()
        if "vmware" in mfr_lower:
            ci_class = "cmdb_ci_vm_instance"
        elif "f5 networks" in mfr_lower:
            ci_class = "cmdb_ci_lb_f5"
        elif "dell" in mfr_lower:
            ci_class = "cmdb_ci_server"
        elif "cisco" in mfr_lower:
            ci_class = "cmdb_ci_ip_firewall" if "fw" in name.lower() else "cmdb_ci_ip_switch"
        elif "synology" in mfr_lower or "netapp" in mfr_lower:
            ci_class = "cmdb_ci_storage_device"
            
        ci_inventory.append({
            "CI_ID": f"CI-{ip.replace('.', '-')}",
            "Name": name,
            "CI_Class": ci_class,
            "IP_Address": ip,
            "MAC_Address": mac if mac else "N/A",
            "Manufacturer": mfr if mfr else "Unknown",
            "Subnet_Range": subnet,
            "Area_or_Purpose": purpose,
            "Status": "Active"
        })
        
    # B. 處理 SBOM 第三方套件 (軟體 CI 關聯)
    if not df_sbom.empty:
        # 先加入主要的應用系統 CI (施工通報系統)
        ci_inventory.append({
            "CI_ID": "CI-MCNS-APP",
            "Name": "施工通報系統 (MCNS)",
            "CI_Class": "cmdb_ci_appl",
            "IP_Address": "10.104.6.103",
            "MAC_Address": "N/A",
            "Manufacturer": "Freeway Bureau Custom",
            "Subnet_Range": "10.104.6.0/24",
            "Area_or_Purpose": "施工通報管理系統網頁服務",
            "Status": "Active"
        })
        seen_ci_names.add("施工通報系統 (MCNS)")
        
        for _, row in df_sbom.iterrows():
            pkg_name = clean_str(row.get("Name\n套件名稱"))
            version = clean_str(row.get("Version\n版本號碼"))
            publisher = clean_str(row.get("publisher\n發行商"))
            license_name = clean_str(row.get("license name\n開源授權"))
            
            if not pkg_name:
                continue
                
            software_name = f"{pkg_name} ({version})"
            if software_name not in seen_ci_names:
                ci_inventory.append({
                    "CI_ID": f"CI-SOFT-{pkg_name.replace('@', '').replace('/', '-')}-{version}",
                    "Name": software_name,
                    "CI_Class": "cmdb_ci_spkg",
                    "IP_Address": "Logical",
                    "MAC_Address": "Logical",
                    "Manufacturer": publisher if publisher else "Open Source",
                    "Subnet_Range": "Logical",
                    "Area_or_Purpose": f"SBOM Dependency | License: {license_name}",
                    "Status": "Installed"
                })
                seen_ci_names.add(software_name)

    # ----------------------------------------------------
    # ETL 階段二： 產製「配置項關係表 (Relationships)」
    # ----------------------------------------------------
    ci_relationships = []
    df_ci_inventory = pd.DataFrame(ci_inventory)
    
    def get_ci_id(dev_name):
        std_name = std_device_name(dev_name)
        match = df_ci_inventory[df_ci_inventory["Name"] == std_name]
        if not match.empty:
            return match.iloc["CI_ID"]
        if std_name and std_name != "-":
            return f"CI-LOG-{std_name.replace(' ', '-').replace('_', '-')}"
        return None

    # A. 物理/管理線路連線 (解析線路清查數據)
    for _, row in df_cable.iterrows():
        src_dev = clean_str(row.get("設備"))
        src_port = clean_str(row.get("Port"))
        tgt_dev = clean_str(row.get("設備.1"))
        tgt_port = clean_str(row.get("Port.3"))
        
        path_panel_1 = clean_str(row.get("Path Panel"))
        path_port_1 = clean_str(row.get("Port.1"))
        
        if not src_dev or src_dev == "-" or not tgt_dev or tgt_dev == "-":
            continue
            
        src_id = get_ci_id(src_dev)
        tgt_id = get_ci_id(tgt_dev)
        
        if src_id and tgt_id:
            port_desc = f"{src_port} -> {tgt_port}"
            if path_panel_1 != "-" and path_panel_1 != "":
                port_desc += f" (經由 {path_panel_1} 配線架 Port {path_port_1})"
                
            ci_relationships.append({
                "Source_CI_ID": src_id,
                "Source_CI_Name": std_device_name(src_dev),
                "Relationship_Type": "Connects to",
                "Target_CI_ID": tgt_id,
                "Target_CI_Name": std_device_name(tgt_dev),
                "Port_Info": port_desc,
                "Description": "交換器實體跳線或設備 Out-of-Band 管理埠口接線"
            })

    # B. 應用程式軟體相依性 (MCNS 依賴開源套件)
    if os.path.exists(sbom_file):
        for _, row in df_sbom.iterrows():
            pkg_name = clean_str(row.get("Name\n套件名稱"))
            version = clean_str(row.get("Version\n版本號碼"))
            if not pkg_name:
                continue
            software_name = f"{pkg_name} ({version})"
            soft_id = get_ci_id(software_name)
            
            if soft_id:
                ci_relationships.append({
                    "Source_CI_ID": "CI-MCNS-APP",
                    "Source_CI_Name": "施工通報系統 (MCNS)",
                    "Relationship_Type": "Depends on",
                    "Target_CI_ID": soft_id,
                    "Target_CI_Name": software_name,
                    "Port_Info": "Logical",
                    "Description": "應用系統程式原始碼引用依賴"
                })

    # C. 防火牆規則與防護平台關聯
    if not df_fw.empty:
        # 取前 100 筆做為 CMDB 防火牆規則範例以防資料量過大
        df_fw_rules = df_fw.dropna(subset=["Rule ID"]).head(100)
        for _, row in df_fw_rules.iterrows():
            rule_id = str(row.get("Rule ID")).split(".")
            rule_name = clean_str(row.get("Name"))
            src_zone = clean_str(row.get("Source Zones"))
            dest_zone = clean_str(row.get("Dest Zones"))
            action = clean_str(row.get("Action"))
            
            rule_ci_id = f"CI-RULE-{rule_id}"
            rule_ci_name = f"Rule {rule_id}: {rule_name}"
            
            # 將規則本身也加入配置項 (防火牆規則 CI)
            ci_inventory.append({
                "CI_ID": rule_ci_id,
                "Name": rule_ci_name,
                "CI_Class": "cmdb_ci_firewall_rule",
                "IP_Address": "Security Policy",
                "MAC_Address": "Security Policy",
                "Manufacturer": "Cisco Firepower",
                "Subnet_Range": f"Zone: {src_zone} -> {dest_zone}",
                "Area_or_Purpose": f"防火牆過濾規則 | Action: {action}",
                "Status": "Active"
            })
            
            # 關聯至核心防火牆機器
            for fw_name in ["CLNO-FW01", "CLNO-FW02"]:
                fw_id = get_ci_id(fw_name)
                if fw_id:
                    ci_relationships.append({
                        "Source_CI_ID": fw_id,
                        "Source_CI_Name": fw_name,
                        "Relationship_Type": "Applies Rule",
                        "Target_CI_ID": rule_ci_id,
                        "Target_CI_Name": rule_ci_name,
                        "Port_Info": f"Action: {action}",
                        "Description": f"防火牆安全防護原則套用"
                    })

    # 重新儲存最終結果
    df_ci_inventory_final = pd.DataFrame(ci_inventory)
    df_relationships_final = pd.DataFrame(ci_relationships)
    
    df_ci_inventory_final.to_csv("/workspace/out/cmdb-ci-inventory.csv", index=False, encoding="utf-8-sig")
    df_relationships_final.to_csv("/workspace/out/cmdb-ci-relationships.csv", index=False, encoding="utf-8-sig")
    
    print("ETL 轉換與產製程序順利完成！")

if __name__ == "__main__":
    run_cmdb_etl()