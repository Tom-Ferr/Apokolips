# THE PROJECT : PESTILENCE

Subject version : 4
Team : tde-cama, knerini

## Guidelines

Languages : C, Assembly

Create a virus program that silently puts a signature inside binaries (ELF 64-bit).
The program base is the `Famine` project virus, update with his new signature and its proper functionalities.
The virus does not infect binaries if a specific process is running. The virus has anti-debug functionality to not work if a debugger is used with.
If anti-debug protection is skipped, the infection routine has to be partly obfuscated. Obfuscation is mostly done on the virus binary, where the virus is compressed and crypted the same way used on `woody-woodpacker` project. The symbols table is stripped and the project is compiled with obfuscation flag. Binary static observation is not possible. Dynamically, the difficulty is to found where the virus is decrypted and then skip the 2 anti-debug protections. The obfuscation of the source code is about format : functions and variables renamed with unexplicit names, one line functions and strings crypted with xtea algorythm, decrypted only before usage then discarded.
For bonus, the virus still handles 32-bit binary and sh scripts, the recursive and the infinite loop herited from `Famine`. But now, the virus is also polymorph.

## Resources used

Same as `Famine` because the code is mainly the same.
- [Xtea](https://cryptography.fandom.com/wiki/XTEA), Crypto Wiki (2010)

## Program

Compile the whole program with `make`.

Run program `./Pestilence`
Run program with recursive `./Pestilence -r`
Run program with infinite loop `./Pestilence -w`

### Behaviour

The program launches a daemon with the command `./Pestilence` and infects all binaries inside /tmp/test and /tmp/test2 directories. Virus writes the signature inside the program : "Pestilence version 1.0 (c)oded by -" and rewrite the entire binary. The infected binary is still able to executes itself as it is.
The virus does not infect if a specific program is running (like `gdb`).

## Knowledge

The main code used for this program comes from the `Famine` project, with the encryption/decryption and compression/decompression from `woody-wodpacker`.
More depth with `gdb` usage.