from scapy.all import IP, ICMP, sr, TCP,UDP, Ether, ARP, srp

def echo_ICMP(cidr_alvo):
    ativos = []
    respondidos = []
    pacoteEcho = IP(dst=cidr_alvo) / ICMP()
    respondidos, nao_res = sr(pacoteEcho,timeout=2,verbose=0)

    for enviado, recebido in respondidos:
        if (recebido.haslayer(ICMP) and recebido.getlayer(ICMP).type == 0):
            ativos.append(recebido.src) #se o resultado  for uma resposta echo reply, coloca ele na lista

    return ativos


def syn_ping(cidr_alvo):
    pacoteSYN = IP(dst=cidr_alvo) / TCP(dport=443, flags='S')
    ativos = []
    respondidos = []
    respondidos, nao_res = sr(pacoteSYN,timeout=2,verbose=0)

    for enviado, recebido in respondidos:
        if(recebido.haslayer(TCP)):
            ativos.append(recebido.src)

    return ativos

def ack_ping(cidr_alvo):
    ativos = []
    pacoteACK = IP(dst=cidr_alvo) / TCP(dport=80, flags='A')
    respondidos, nao_res = sr(pacoteACK,timeout=2,verbose=0)
    for enviado, recebido in respondidos:
        if(recebido.haslayer(TCP)):
            if int(recebido.getlayer(TCP).flags) & 0x04: ativos.append(recebido.src)  # RST
    
    return ativos

def udp_ping(cidr_alvo):
    #envia pra uma porta que provavelmente esta fechada(menos conhecida) pro host responder com icmp port unreachable
    ativos = []
    pacoteUDP = IP(dst=cidr_alvo)/UDP(dport=31338)
    respondidos, nao_res = sr(pacoteUDP,timeout=2,verbose=0)
    for enviado, recebido in respondidos:
        if(recebido.haslayer(ICMP)):
            if(recebido.getlayer(ICMP).type == 3 and recebido.getlayer(ICMP).code ==3 and recebido.src == enviado.dst): ativos.append(recebido.src)
    return ativos

def arp_ping(cidr_alvo):
    ativos = []
    pacoteARP = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr_alvo) #ff:ff:ff faz com que todos os dispositivos da rede local recebam a mensagem
    respondidos, nao_res = srp(pacoteARP, timeout=3, retry=2, verbose=0)
    for enviado, recebido in respondidos:
        ativos.append(recebido.getlayer(ARP).psrc)  #psrc = protocol source: endereco de ip de origem de quem enviou o pacote
    return ativos