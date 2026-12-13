import socket
import ipaddress
from formatacao import form_synscan, form_udpscan, form_XMASscan, form_Uniao, form_pingsweep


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
            ipaddress.ip_network(alvo, strict=False)   # so valida
        except ValueError:
            print("CIDR inválido.")
            return
    else:
        ip = dominio(alvo)
        if ip is None:                                  # (antes testava "alvo", que nunca e None)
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
    if escolha not in (2, 3, 4, 5):
        print("Opção inválida. Digite um número de 1 a 5.")
        return
    if eh_faixa:                                        # varrer portas de uma faixa misturaria os hosts
        print("Faixa de rede só vale para o ping sweep.")
        return

    portas = escolher_portas()
    if portas is None:
        return
    inicial, final = portas

    match escolha:
        case 2:
            form_synscan(alvo, inicial, final)
        case 3:
            form_udpscan(alvo, inicial, final)
        case 4:
            form_XMASscan(alvo, inicial, final)
        case 5:
            form_Uniao(alvo, inicial, final)


try:
    op_main()
except (KeyboardInterrupt, EOFError):
    print("\nOperação cancelada pelo usuário.")