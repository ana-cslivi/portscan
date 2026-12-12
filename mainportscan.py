import synscan
from formatacao import form_synscan, form_udpscan, form_XMASscan, form_Uniao, form_pingsweep
import socket
import ipaddress


def dominio(alvo):
    try:
        return socket.gethostbyname(alvo)
    except (socket.gaierror, UnicodeError):
        return None

def escolher_portas():
    try:
        inicial = int(input("Digite a porta inicial:"))
    except ValueError:
        print("Entrada inválida. Digite apenas números inteiros."); return
    if (inicial < 1 or inicial > 65535): print("Valor fora de escopo."); return
    try:
        final = int(input("Digite a porta final: "))
    except ValueError:
        print("Entrada inválida. Digite apenas números inteiros."); return
    if (final < 1 or final > 65535): print("Valor fora de escopo."); return
    return inicial,final

def op_main():

    alvo = input("Digite o alvo: ")
    if not alvo.strip():
        print("O alvo não pode ser vazio.")
        return
    if("/" in alvo):
        try:
            ipaddress.ip_network(alvo, strict=False)
            alvo_cidr = alvo
        except ValueError:
            print("CIDR inválido.")
            return
    else: 
        ip = dominio(alvo)
        if alvo is None:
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
    match escolha:
        case 1:
            form_pingsweep(alvo)
        case 2:
            try:
                inicial, final = escolher_portas()
            except TypeError:
                return
            form_synscan(alvo, inicial, final)
        case 3:
            try:
                inicial, final = escolher_portas()
            except TypeError:
                return
            form_udpscan(alvo,inicial,final)
        case 4:
            try:
                inicial, final = escolher_portas()
            except TypeError:
                return
            form_XMASscan(alvo,inicial,final)
        case 5:
            try:
                inicial, final = escolher_portas()
            except TypeError:
                return
            form_Uniao(alvo,inicial,final)
        case _:
            print("Opção inválida. Digite um número de 1 a 5.")


try:
    op_main()
except (KeyboardInterrupt, EOFError):
    print("\nOperação cancelada pelo usuário.")