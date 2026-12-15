import socket
import ipaddress
from formatacao import form_synscan, form_udpscan, form_XMASscan, form_Uniao, form_pingsweep, form_synpingsweep

def dominio(alvo):
    try:
        return socket.gethostbyname(alvo)
    except (socket.gaierror, UnicodeError):
        return None

def escolher_portas():
    try:
        inicial = int(input("Digite a porta inicial: "))
        final = int(input("Digite a porta final: "))
    except ValueError:
        print("Entrada inválida. Digite apenas números inteiros.")
        return None
    if not (1 <= inicial <= final <= 65535):
        print("Valor fora de escopo.")
        return None
    return inicial, final

def op_main():
    alvo = input("Digite o alvo: ").strip()
    if not alvo:
        print("O alvo não pode ser vazio.")
        return

    eh_faixa = "/" in alvo
    if eh_faixa:
        try:
            ipaddress.ip_network(alvo, strict=False)  
        except ValueError:
            print("CIDR inválido.")
            return
    else:
        ip = dominio(alvo)
        if ip is None:                                
            print("Domínio ou IP inválido/não resolvido.")
            return
        print(f"{alvo} resolvido para {ip}")
        alvo = ip

    print("""Escolha o tipo de scan desejado:
    1.PING SWEEP
    2.SYN SCAN
    3.UDP SCAN
    4.XMAS SCAN
    5.TODOS""")

    try:
        escolha = int(input())
    except ValueError:
        print("Opção inválida. Digite um número de 1 a 5.")
        return

    if escolha == 1:
        form_pingsweep(alvo)
        return
    
    if escolha > 5 and escolha > 0:
        print("Opção inválida. Digite um número de 1 a 5.")
        return
    if eh_faixa and escolha != 2:                 
        print("Faixa de rede só vale para o SYN.")
        return

    portas = escolher_portas()
    if portas is None:
        return
    inicial, final = portas

    match escolha:
        case 2:
            if eh_faixa:
                return form_synpingsweep(alvo,inicial,final)
            form_synscan(alvo, inicial, final)
        case 3:
            form_udpscan(alvo, inicial, final)
        case 4:
            form_XMASscan(alvo, inicial, final)
        case 5:
            form_Uniao(alvo, inicial, final)

op_main()