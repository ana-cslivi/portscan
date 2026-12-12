from synscan import analise_pacotesSYN
from udpscan import analise_pacotesUDP
from xmasscan import analise_pacotesXMAS
from pingsweep import echo_ICMP, syn_ping, ack_ping, udp_ping, arp_ping
import socket
import ipaddress
from scapy.all import conf, get_if_addr

def nome_servico(porta, protocolo):
    try:
        return socket.getservbyport(porta,protocolo)
    except OSError:
        return "Desconhecido" 

def form_synscan(alvo, inicial, final):
    syn_abertas = []
    servicos_abertas = []
    print("======= SYN SCAN =======")
    gerar_synscan = []
    print("-- Envio de pacotes em andamento... --")
    gerar_synscan = analise_pacotesSYN(alvo, inicial, final)
    valor = inicial
    for item in gerar_synscan:
        if (item == 1): 
            print(f"Porta {valor} = Aberta")
            syn_abertas.append(valor)
            servicos_abertas.append(nome_servico(valor,"tcp"))
        elif (item == 0): print(f"Porta {valor} = Fechada")
        elif (item == 2): print(f"Porta {valor} = Filtrada")
        elif (item == 3): print(f"Porta {valor} = Resposta inesperada")   
        valor = valor + 1
    print("As portas abertas encontradas são:", end=" ")
    print(syn_abertas, end= " ")
    print("Servicos:", end=" ")
    print(servicos_abertas)

def form_udpscan(alvo, inicial, final):
    print("======= UDP SCAN =======")
    gerar_udpscan = []
    print("-- Envio de pacotes em andamento... --")
    gerar_udpscan = analise_pacotesUDP(alvo, inicial, final)
    valor = inicial
    for item in gerar_udpscan:
        if (item == 1): print(f"Porta {valor} = Aberta")
        elif (item == 0): print(f"Porta {valor} = Fechada")
        elif (item == 2): print(f"Porta {valor} = Filtrada")
        elif (item == 3): print(f"Porta {valor} = Aberta/Filtrada") 
        valor = valor + 1

def form_XMASscan(alvo,inicial,final):
    print("======= XMAS SCAN =======")
    gerar_xmascan = []
    print("-- Envio de pacotes em andamento... --")
    gerar_xmascan = analise_pacotesXMAS(alvo, inicial, final)
    valor = inicial
    for item in gerar_xmascan:
        if (item == 1): print(f"Porta {valor} = Aberta/Filtrada")
        elif (item == 0): print(f"Porta {valor} = Fechada")
        elif (item == 2): print(f"Porta {valor} = Filtrada")
        valor = valor + 1

def toStringXMAS(atual):
    aux = None 
    if (atual == 1): aux = "Aberta/filtrada"
    elif (atual == 0): aux = "Fechada"
    elif (atual == 2): aux = "Filtrada"
    return aux 

def toStringUDP(atual):
    aux = None 
    if (atual == 1): aux = "Aberta"
    elif (atual == 0): aux = "Fechada"
    elif (atual == 2): aux = "Filtrada"
    elif (atual == 3): aux = "Aberta/Filtrada"
    return aux 

def toStringSYN(atual):
    aux = None 
    if (atual == 1): aux = "Aberta"
    elif (atual == 0): aux = "Fechada"
    elif (atual == 2): aux = "Filtrada"
    elif (atual == 3): aux = "Nao TCP"
    return aux 

def form_Uniao(alvo,inicial,final):
    gerar_synscan = []
    gerar_udpscan = []
    gerar_xmascan = []
    print("=== SYN, UDP E XMAS SCAN ===")
    print("-- Envio de pacotes em andamento... --")
    gerar_synscan = analise_pacotesSYN(alvo,inicial,final)
    gerar_udpscan = analise_pacotesUDP(alvo,inicial,final)
    gerar_xmascan = analise_pacotesXMAS(alvo,inicial,final)
    print(f"{'Porta':^8}{'SYN':^10}{'UDP':^12}{'XMAS':^10}")
    for item in range(inicial,final+1):
        i = item - inicial
        print(f"{item: ^8} {toStringSYN(gerar_synscan[i]): ^10} {toStringUDP(gerar_udpscan[i]): ^12} {toStringXMAS(gerar_xmascan[i]): ^10}")

def faixa_local(alvo_cidr):
    meu_ip = ipaddress.ip_address(get_if_addr(conf.iface))
    rede = ipaddress.ip_network(alvo_cidr, strict=False)
    return rede

def form_pingsweep(alvo_cidr):
    print("faixa_local:", faixa_local(alvo_cidr))
    ativos = set()
    print("=== Analisando alvo... ===")

    if faixa_local(alvo_cidr):                  # rede do laboratório: só ARP
        ativos.update(arp_ping(alvo_cidr))
    else:                                       # fora da rede local
        ativos.update(echo_ICMP(alvo_cidr))
        ativos.update(syn_ping(alvo_cidr))
        ativos.update(ack_ping(alvo_cidr))
        ativos.update(udp_ping(alvo_cidr))

    ativos = sorted(ativos, key=ipaddress.ip_address)
    if not ativos:
        print("Nenhum host ativo encontrado")
        return
    print("Hosts ativos encontrados:")
    for ip in ativos:
        print(ip)

