from scapy.all import rdpcap
import scapy.layers.l2
import pandas as pd
import shutil

pd.set_option("mode.chained_assignment", None)

def ftextract(path):
    print(f"Opening {path} ...")
    cap = rdpcap(path)
    print("Extracting features...")

    FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
    i = 0
    srcl, dstl, timel, dtl, tcpl, udpl, dnsl, icmpl, lengthl, sportl, dportl, synl, ackl, pshl, finl, urgl, rstl = ([] for _ in range(17))

    for pkt in cap:
        src, dst, time, dt, tcp, udp, dns, icmp, length, sport, dport, fin, syn, rst, psh, ack, urg = (0 for _ in range(17))
        if type(pkt) != scapy.layers.l2.Ether or (not pkt.haslayer("IP")):
            i += 1
            continue
        src = pkt["IP"].src
        dst = pkt["IP"].dst
        time = float(pkt.time)
        if i > 0:
            dt = float(cap[i].time - cap[i-1].time)
        if pkt.haslayer("UDP"):
            udp = 1
            sport = pkt["UDP"].sport
            dport = pkt["UDP"].dport
        else:
            udp = 0
        if pkt.haslayer("TCP"):
            tcp = 1
            sport = pkt["TCP"].sport
            dport = pkt["TCP"].dport
            flag = pkt["TCP"].flags
            if flag & FIN: fin = 1
            if flag & SYN: syn = 1
            if flag & RST: rst = 1
            if flag & PSH: psh = 1
            if flag & ACK: ack = 1
            if flag & URG: urg = 1
        else:
            tcp = 0
        icmp = 1 if pkt.haslayer("ICMP") else 0
        dns = 1 if pkt.haslayer("DNS") else 0
        length = pkt["IP"].len - pkt["IP"].ihl

        srcl.append(src); dstl.append(dst); timel.append(time); dtl.append(dt)
        tcpl.append(tcp); udpl.append(udp); dnsl.append(dns); icmpl.append(icmp)
        lengthl.append(length); sportl.append(sport); dportl.append(dport)
        synl.append(syn); ackl.append(ack); pshl.append(psh); finl.append(fin)
        urgl.append(urg); rstl.append(rst)
        i += 1
    del cap

    df = pd.DataFrame({"src": srcl, "dst": dstl, "time": timel, "dt": dtl, "tcp": tcpl, "udp": udpl,
                        "dns": dnsl, "icmp": icmpl, "length": lengthl, "sport": sportl, "dport": dportl,
                        "syn": synl, "ack": ackl, "psh": pshl, "fin": finl, "urg": urgl, "rst": rstl})

    src, dst, pckts, duration, rate, pmean, pstd, pmax, pmin, tcp, udp, dns, icmp, syn, ack, psh, fin, urg, rst, sport, dport = ([] for _ in range(21))

    for name, group in df.groupby(["src", "dst"]):
        count = len(group)
        if count < 2:
            continue
        src.append(name[0]); dst.append(name[1])
        dur = sum(group["dt"])
        pckts.append(count); duration.append(dur)
        rate.append(count / dur)
        pmean.append(group["length"].mean()); pstd.append(group["length"].std())
        pmax.append(group["length"].max()); pmin.append(group["length"].min())
        tcpcount = sum(group["tcp"])
        tcp.append(tcpcount); udp.append(sum(group["udp"])); dns.append(sum(group["dns"])); icmp.append(sum(group["icmp"]))
        if tcpcount:
            syn.append(sum(group["syn"]) / tcpcount); ack.append(sum(group["ack"]) / tcpcount)
            psh.append(sum(group["psh"]) / tcpcount); fin.append(sum(group["fin"]) / tcpcount)
            urg.append(sum(group["urg"]) / tcpcount); rst.append(sum(group["rst"]) / tcpcount)
        else:
            syn.append(0); ack.append(0); psh.append(0); fin.append(0); urg.append(0); rst.append(0)
        sport.append(sum(group["sport"]) / count); dport.append(sum(group["dport"]) / count)

    return pd.DataFrame({"src": src, "dst": dst, "packets": pckts, "duration": duration, "rate": rate,
                          "mean": pmean, "std": pstd, "max": pmax, "min": pmin, "tcp": tcp, "udp": udp,
                          "dns": dns, "icmp": icmp, "syn": syn, "ack": ack, "psh": psh, "fin": fin,
                          "urg": urg, "rst": rst, "sport": sport, "dport": dport})


benign_df = ftextract("benign.pcap")
benign_df["output"] = 0

attack_df = ftextract("attack.pcap")
attack_df["output"] = 1

combined = pd.concat([benign_df, attack_df], ignore_index=True)

shutil.copy("X_train.csv", "X_train_original_backup.csv")
shutil.copy("y_train.csv", "y_train_original_backup.csv")

combined.drop(columns=["output"]).to_csv("X_train.csv", index=False)
combined[["output"]].to_csv("y_train.csv", index=False)

print(f"Retrained dataset: {len(combined)} flows ({attack_df.shape[0]} malicious, {benign_df.shape[0]} benign)")
