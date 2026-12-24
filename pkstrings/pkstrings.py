#!/usr/bin/python3

# pkstrings.py
# Version 2026.12.23+
# by Jason Summers
#
# A script to decode text strings in some PKWARE executable files
#
# Terms of use: MIT license. See COPYING.txt.

import sys
import struct

default_nbytes_to_fingerprint = 16384

crc32_tab = [
    0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac,
    0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
    0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
    0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c ]

def mycrc32(data):
    crc = 0
    crc = crc ^ 0xffffffff

    for i in range(len(data)):
        crc = (crc >> 4) ^ crc32_tab[(crc & 0xf) ^ (data[i] & 0xf)];
        crc = (crc >> 4) ^ crc32_tab[(crc & 0xf) ^ (data[i] >> 4)];

    crc = crc ^ 0xffffffff
    return crc

class file_context:
    def __init__(fctx, ctx):
        fctx.items = []
        fctx.embedded_objects = []
        fctx.errmsg = ''
        fctx.is_ext_exe = False

class context:
    def __init__(ctx):
        ctx.knownfiles = []

class item:
    def __init__(self, endpos, ilen, bshift, id):
        self.endpos = endpos
        self.ilen = ilen
        self.bshift = bshift
        self.item_id = id

class knownfile:
    def __init__(self, file_id, fingerprint, warn1, warn2, warn3):
        self.file_id = file_id
        self.fingerprint = fingerprint
        self.warn1 = warn1
        self.warn2 = warn2
        self.warn3 = warn3

def getbyte_codeimage(ctx, fctx, offset):
    return fctx.codeimage[offset]

def getu32_exeheader(ctx, fctx, offset):
    val = (struct.unpack("<L", fctx.exeheader[offset:offset+4]))[0]
    return val

def getu16_exeheader(ctx, fctx, offset):
    val = fctx.exeheader[offset] + 256*fctx.exeheader[offset+1]
    return val

def gets16_exeheader(ctx, fctx, offset):
    val = getu16_exeheader(ctx, fctx, offset)
    if val >= 0x8000:
        val -= 0x10000
    return val

def pks_add_new_knownfile(ctx, file_id, fingerprint, warn1=False, warn2=False, warn3=False):
    ff = knownfile(file_id, fingerprint, warn1, warn2, warn3)
    ctx.knownfiles.append(ff)

def pks_init_knownfiles(ctx):
    pks_add_new_knownfile(ctx, 'zipsfx0.90', 0x2400c6f5)
    pks_add_new_knownfile(ctx, 'zipsfx0.92', 0x8f7a3dd1)
    pks_add_new_knownfile(ctx, 'zipsfx1.01', 0xaa816885)
    # Caution: An OS/2 self-extractor module smaller than about 16kb
    # (nbytes_to_fingerprint) would probably be incompatible with our
    # fingerprinting scheme. The known files are large enough.
    pks_add_new_knownfile(ctx, 'zipsfx1.01-OS/2-fam', 0xb13e4c2f, warn2=True)
    pks_add_new_knownfile(ctx, 'zipsfx1.01-OS/2-prot', 0x4b1138cc, warn2=True)
    # (There is no DOS zipsfx1.02.)
    pks_add_new_knownfile(ctx, 'zipsfx1.02-OS/2-fam', 0x6378b1c3, warn2=True)
    pks_add_new_knownfile(ctx, 'zipsfx1.02-OS/2-prot', 0xac645d85, warn2=True)
    pks_add_new_knownfile(ctx, 'zipsfx1.10', 0xf1ac0279, warn2=True)
    pks_add_new_knownfile(ctx, 'zipsfx1.10-export', 0x1afde3b7, warn2=True)
    pks_add_new_knownfile(ctx, 'zipsfx1.11-IBM', 0xf3008c11, warn3=True)
    pks_add_new_knownfile(ctx, 'zipsfx2.04c', 0xde4cabec)
    pks_add_new_knownfile(ctx, 'zipsfx2.04c-reg', 0xfb93f922)
    pks_add_new_knownfile(ctx, 'zipsfx2.04e', 0x72b5183a)
    pks_add_new_knownfile(ctx, 'zipsfx2.04e-reg', 0x6a2aad04)
    pks_add_new_knownfile(ctx, 'zipsfx2.04g', 0xfae98b00)
    pks_add_new_knownfile(ctx, 'zipsfx2.04g-swmkt', 0xc720b5aa)
    pks_add_new_knownfile(ctx, 'zipsfx2.04g-reg', 0xad5aa1cf)
    pks_add_new_knownfile(ctx, 'zipsfx2.04g-reg-swmkt', 0xa451d121)
    pks_add_new_knownfile(ctx, 'zipsfx2.04-reg-french', 0xcb59c47f, warn2=True)
    pks_add_new_knownfile(ctx, 'pksfx2.49', 0x94fdb73c)
    pks_add_new_knownfile(ctx, 'zipsfx2.50', 0x50b92554)
    pks_add_new_knownfile(ctx, 'zipsfx2.50-reg', 0xf6690492)

    pks_add_new_knownfile(ctx, 'pkzip0.80', 0x43eeabaf, warn3=True)
    pks_add_new_knownfile(ctx, 'pkzip0.90', 0xa6762e60)
    pks_add_new_knownfile(ctx, 'pkzip0.92', 0x3d39db50)
    pks_add_new_knownfile(ctx, 'pkzip1.00', 0x95ac3307)
    pks_add_new_knownfile(ctx, 'pkzip1.01', 0x6df9fa67)
    pks_add_new_knownfile(ctx, 'pkzip1.01-IBM', 0xf6c36c82)
    pks_add_new_knownfile(ctx, 'pkzip1.01-OS/2-fam', 0xd7ab9b9b)
    pks_add_new_knownfile(ctx, 'pkzip1.01-OS/2-prot', 0x870b9883)
    pks_add_new_knownfile(ctx, 'pkzip1.02', 0xaf358298)
    pks_add_new_knownfile(ctx, 'pkzip1.09-OS/2-prot-IBM', 0x61709453, warn3=True)
    pks_add_new_knownfile(ctx, 'pkzip1.10', 0xbd3c0723)
    pks_add_new_knownfile(ctx, 'pkzip1.10-export', 0x16788efe)
    pks_add_new_knownfile(ctx, 'pkzip1.10-IBM', 0xb6aba5d2)
    pks_add_new_knownfile(ctx, 'pkzip1.10-MS', 0x5a5b5ba6, warn3=True)
    pks_add_new_knownfile(ctx, 'pkzip1.11-IBM', 0x4cc0fb65, warn3=True)
    pks_add_new_knownfile(ctx, 'pkzip1.93', 0xc76976f4, warn3=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04c', 0x60788bda, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04c-reg', 0xb2c339bf, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04e', 0x75ea90e7, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04e-reg', 0x84cc47aa, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04g', 0x42b0cb79, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04g-swmkt', 0x8dd06dfa, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04g-reg', 0xc2ecee66, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04g-reg-swmkt', 0xc4d2985b, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.04-reg-french', 0xd24d95bc, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.06-IBM', 0xe2d25046, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.50', 0x3a199e25, warn1=True)
    pks_add_new_knownfile(ctx, 'pkzip2.50-reg', 0x294e9e9f, warn1=True)

    pks_add_new_knownfile(ctx, 'pkunzip0.80', 0xf96a8c86, warn3=True)
    pks_add_new_knownfile(ctx, 'pkunzip0.90', 0xa7edca44)
    pks_add_new_knownfile(ctx, 'pkunzip0.92', 0xa0bdf7d1)
    pks_add_new_knownfile(ctx, 'pkunzip1.00', 0xaea5d812)
    pks_add_new_knownfile(ctx, 'pkunzip1.01', 0x7423970a)
    pks_add_new_knownfile(ctx, 'pkunzip1.01-export', 0x3d3e0a6e)
    pks_add_new_knownfile(ctx, 'pkunzip1.01-IBM', 0x42ad55cc)
    pks_add_new_knownfile(ctx, 'pkunzip1.01-OS/2-fam', 0x77cacb1b, warn2=True)
    pks_add_new_knownfile(ctx, 'pkunzip1.01-OS/2-prot', 0x933b63c9, warn2=True)
    pks_add_new_knownfile(ctx, 'pkunzip1.02', 0x9f66f20e)
    pks_add_new_knownfile(ctx, 'pkunzip1.02-export', 0x41cb80de)
    pks_add_new_knownfile(ctx, 'pkunzip1.09-OS/2-fam-IBM', 0x35ef82b5, warn3=True)
    pks_add_new_knownfile(ctx, 'pkunzip1.09-OS/2-prot-IBM', 0x16767fa9, warn3=True)
    pks_add_new_knownfile(ctx, 'pkunzip1.10', 0x8a352fe4)
    pks_add_new_knownfile(ctx, 'pkunzip1.10-export', 0x4f000d45)
    pks_add_new_knownfile(ctx, 'pkunzip1.10-MS', 0x43cb5620, warn3=True)
    pks_add_new_knownfile(ctx, 'pkunzip1.11-IBM', 0x7518aa1c, warn3=True)
    pks_add_new_knownfile(ctx, 'pkunzip1.11-OS/2-prot-IBM', 0x59eef2fe, warn3=True)
    pks_add_new_knownfile(ctx, 'pkunzip1.93', 0xbe66e241, warn3=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04c', 0x50280eea, warn1=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04c-reg', 0x5d9698f3, warn2=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04e', 0xb886fbb4, warn1=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04e-reg', 0xc9935d06, warn2=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04g', 0xb724c756, warn1=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04g-swmkt', 0xe2d89fba, warn1=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04g-reg', 0x5b8838d0, warn1=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04g-reg-swmkt', 0x7877c6dd, warn1=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.04-reg-french', 0x68e57e0c, warn1=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.06-IBM', 0x6b882239, warn2=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.50', 0xfb9a09f3, warn1=True)
    pks_add_new_knownfile(ctx, 'pkunzip2.50-reg', 0xc9d37588, warn2=True)

    pks_add_new_knownfile(ctx, 'zip2exe0.90', 0x027918a9)
    pks_add_new_knownfile(ctx, 'zip2exe0.92', 0xe26b9d22)
    pks_add_new_knownfile(ctx, 'zip2exe1.01', 0xc843808c)
    pks_add_new_knownfile(ctx, 'zip2exe1.01-OS/2-fam', 0x03744bf6, warn2=True)
    pks_add_new_knownfile(ctx, 'zip2exe1.02', 0xd7d91a43)
    pks_add_new_knownfile(ctx, 'zip2exe1.02-OS/2-fam', 0x22858985, warn2=True)
    pks_add_new_knownfile(ctx, 'zip2exe1.10', 0xb4c5611a)
    pks_add_new_knownfile(ctx, 'zip2exe1.10-export', 0x1fcda67d)
    pks_add_new_knownfile(ctx, 'zip2exe2.04c', 0x1b4f68ed)
    pks_add_new_knownfile(ctx, 'zip2exe2.04c-reg', 0xed7c8433)
    pks_add_new_knownfile(ctx, 'zip2exe2.04e', 0x4e6cba6b)
    pks_add_new_knownfile(ctx, 'zip2exe2.04e-reg', 0xc3cc0a87)
    pks_add_new_knownfile(ctx, 'zip2exe2.04g', 0xcda32810)
    pks_add_new_knownfile(ctx, 'zip2exe2.04g-swmkt', 0xb03af9d1)
    pks_add_new_knownfile(ctx, 'zip2exe2.04g-reg', 0x77fb9baf)
    pks_add_new_knownfile(ctx, 'zip2exe2.04-reg-french', 0x65a04c4a)
    pks_add_new_knownfile(ctx, 'zip2exe2.50', 0xec9b2d59)
    pks_add_new_knownfile(ctx, 'zip2exe2.50-reg', 0x2f201f50)

    # (pkzipfix introduced in v0.92.)
    pks_add_new_knownfile(ctx, 'pkzipfix0.92', 0x3a252515)
    pks_add_new_knownfile(ctx, 'pkzipfix1.01', 0x6a1c5464)
    pks_add_new_knownfile(ctx, 'pkzipfix1.01-OS/2-fam', 0xe7154282, warn2=True)
    # (There is no pkzipfix1.02.)
    pks_add_new_knownfile(ctx, 'pkzipfix1.10', 0x62d6ef8a)
    # (There is no unique pkzipfix1.10-export.)
    pks_add_new_knownfile(ctx, 'pkzipfix2.04c', 0xee8f66ad)
    pks_add_new_knownfile(ctx, 'pkzipfix2.04e', 0x97a12502)
    pks_add_new_knownfile(ctx, 'pkzipfix2.04g', 0xd466fb3b)
    # (There is no unique pkzipfix2.04g-reg.)
    pks_add_new_knownfile(ctx, 'pkzipfix2.04-reg-french', 0xe699e392, warn2=True)
    pks_add_new_knownfile(ctx, 'pkzipfix2.50', 0x816fdbf0)
    # (There is no unique pkzipfix2.50-reg.)

    pks_add_new_knownfile(ctx, 'putav1.10', 0x2bc77814, warn2=True)
    pks_add_new_knownfile(ctx, 'putav2.04c-reg', 0xf9f4f7ce, warn3=True)
    pks_add_new_knownfile(ctx, 'putav2.04e-reg', 0x33ce407b, warn3=True)
    pks_add_new_knownfile(ctx, 'putav2.04g-reg', 0x019de59d, warn3=True)
    pks_add_new_knownfile(ctx, 'putav2.50-reg', 0x27ed83e5, warn3=True)

    pks_add_new_knownfile(ctx, 'pkcfg2.04c-reg', 0x88c81c55)
    pks_add_new_knownfile(ctx, 'pkcfg2.04e-reg', 0xe4eff6c2)
    pks_add_new_knownfile(ctx, 'pkcfg2.04g-reg', 0x1b4feb35)
    pks_add_new_knownfile(ctx, 'pkcfg2.04-reg-french', 0x47409232)

    pks_add_new_knownfile(ctx, 'pkzfind1.0', 0x5a72381d)
    pks_add_new_knownfile(ctx, 'pkzfind1.1', 0xa4833a92)

# (pks_add_new_item)
def pks_ii(fctx, endpos, ilen, bshift, id):
    ii = item(endpos, ilen, bshift, id)
    fctx.items.append(ii)

# (pks_add_new_embedded_object)
def pks_eo(fctx, endpos, ilen, id):
    ii = item(endpos, ilen, 0, id)
    ii.filename = id + ".tmp"
    fctx.embedded_objects.append(ii)

def pks_init_items(ctx, fctx):
    if fctx.file_id=='zipsfx0.90':
        pks_ii(fctx, 12804-512, 436, 6, 'reg_info')
        pks_ii(fctx, 13549-512, 744, 5, 'terms')
        pks_ii(fctx, 14137-512, 587, 4, 'usage')
        pks_ii(fctx, 14311-512, 173, 3, 'intro')
        pks_ii(fctx, 14910-512, 416, 0, 'strings_1')
        pks_ii(fctx, 15052-512, 142, 0, 'strings_2')

    if fctx.file_id=='zipsfx0.92':
        pks_ii(fctx, 12548-512, 436, 6, 'reg_info')
        pks_ii(fctx, 13293-512, 744, 5, 'terms')
        pks_ii(fctx, 13881-512, 587, 4, 'usage')
        pks_ii(fctx, 14055-512, 173, 3, 'intro')
        pks_ii(fctx, 14654-512, 416, 0, 'strings_1')
        pks_ii(fctx, 14791-512, 137, 0, 'strings_2')

    if fctx.file_id=='zipsfx1.01':
        pks_ii(fctx, 12900-512, 436, 6, 'reg_info')
        pks_ii(fctx, 13625-512, 724, 5, 'terms')
        pks_ii(fctx, 14211-512, 585, 4, 'usage')
        pks_ii(fctx, 14363-512, 151, 3, 'intro')
        pks_ii(fctx, 14963-512, 421, 0, 'strings_1')
        pks_ii(fctx, 15101-512, 137, 0, 'strings_2')

    if fctx.file_id=='zipsfx2.04c':
        pks_ii(fctx, 15456+82,  450, 4, 'reg_info')
        pks_ii(fctx, 15667+46,  173, 4, 'intro')
        pks_ii(fctx, 16211+133, 630, 4, 'terms')
        pks_ii(fctx, 17103-128, 629, 4, 'usage')
        pks_ii(fctx, 17868-128, 686, 0, 'strings_1')
        pks_ii(fctx, 18040-128, 152, 0, 'strings_2')

    if fctx.file_id=='zipsfx2.04c-reg':
        pks_ii(fctx, 15058+17, 227, 4, 'reg_info')
        pks_ii(fctx, 15163+88, 175, 4, 'intro')
        pks_ii(fctx, 15703+26, 477, 4, 'terms')
        pks_ii(fctx, 16303+56, 629, 4, 'usage')
        pks_ii(fctx, 17372+8, 686, 0, 'strings_1')
        pks_ii(fctx, 17476+76, 152, 0, 'strings_2')

    if fctx.file_id=='zipsfx2.04g' or fctx.file_id=='zipsfx2.04e':
        pks_ii(fctx, 15857+49,  450, 4, 'reg_info')
        pks_ii(fctx, 16044+37,  173, 4, 'intro')
        pks_ii(fctx, 16549+163, 630, 4, 'terms')
        pks_ii(fctx, 17102+241, 629, 4, 'usage')
        pks_ii(fctx, 18236-128, 686, 0, 'strings_1')
        pks_ii(fctx, 18434-128, 152, 0, 'strings_2')

    # "Shareware Marketing" edition
    if fctx.file_id=='zipsfx2.04g-swmkt':
        pks_ii(fctx, 16067+7,   650, 4, 'reg_info')
        pks_ii(fctx, 16192+57,  173, 4, 'intro')
        pks_ii(fctx, 16844+36,  630, 4, 'terms')
        pks_ii(fctx, 17508+3,   629, 4, 'usage')
        pks_ii(fctx, 18233+51,  686, 0, 'strings_1')
        pks_ii(fctx, 18421+61,  152, 0, 'strings_2')

    if fctx.file_id=='zipsfx2.04g-reg' or fctx.file_id=='zipsfx2.04e-reg':
        pks_ii(fctx, 15331+112, 227, 4, 'reg_info')
        pks_ii(fctx, 15595+24,  175, 4, 'intro')
        pks_ii(fctx, 15974+123, 477, 4, 'terms')
        pks_ii(fctx, 16517+210, 629, 4, 'usage')
        pks_ii(fctx, 17598+150, 686, 0, 'strings_1')
        pks_ii(fctx, 17907+39,  152, 0, 'strings_2')

    # "Shareware Marketing" edition
    if fctx.file_id=='zipsfx2.04g-reg-swmkt':
        pks_ii(fctx, 15320+101, 237, 4, 'reg_info')
        pks_ii(fctx, 15535+62,  175, 4, 'intro')
        pks_ii(fctx, 16009+66,  477, 4, 'terms')
        pks_ii(fctx, 16647+58,  629, 4, 'usage')
        pks_ii(fctx, 17651+81,  686, 0, 'strings_1')
        pks_ii(fctx, 17852+78,  152, 0, 'strings_2')

    if fctx.file_id=='pksfx2.49':
        pks_ii(fctx, 17451+1, 300, 4, 'reg_info')
        pks_ii(fctx, 17550+77,  173, 4, 'intro')
        pks_ii(fctx, 18221+48, 641, 4, 'terms')
        pks_ii(fctx, 18898+1, 629, 4, 'usage')
        pks_ii(fctx, 19594+90, 686, 0, 'strings_1')
        pks_ii(fctx, 19811+25, 152, 0, 'strings_2')

    if fctx.file_id=='zipsfx2.50':
        pks_ii(fctx, 17074+76,  606, 4, 'reg_info')
        pks_ii(fctx, 17232+97,  178, 4, 'intro')
        pks_ii(fctx, 17801+6,   477, 4, 'terms')
        pks_ii(fctx, 18435+3,   630, 4, 'usage')
        pks_ii(fctx, 19965-144, 779, 0, 'strings_1')
        pks_ii(fctx, 20118-144, 152, 0, 'strings_2')

    if fctx.file_id=='zipsfx2.50-reg':
        pks_ii(fctx, 16740+37, 233, 4, 'contact')
        pks_ii(fctx, 16862+93, 178, 4, 'intro')
        pks_ii(fctx, 17488+99, 631, 4, 'terms+reg_info')
        pks_ii(fctx, 18157+61, 630, 4, 'usage')
        pks_ii(fctx, 19519+78, 779, 0, 'strings_1')
        pks_ii(fctx, 19674+76, 152, 0, 'strings_2')

    if fctx.file_id=='pkzip0.90':
        pks_ii(fctx, 22560+4,   436, 5, 'reg_info')
        pks_ii(fctx, 23305+6,   746, 3, 'terms')
        pks_ii(fctx, 24083+66,  837, 6, 'usage')
        pks_ii(fctx, 24282+8,   140, 4, 'intro')
        pks_ii(fctx, 25192+59,  719, 0, 'strings_2')
        pks_ii(fctx, 25385+11,  142, 0, 'strings_1')

    if fctx.file_id=='pkzip0.92':
        pks_ii(fctx, 23093+15,  436, 5, 'reg_info')
        pks_ii(fctx, 23778+77,  746, 3, 'terms')
        pks_ii(fctx, 24546+73,  763, 6, 'usage')
        pks_ii(fctx, 24668+92,  140, 4, 'intro')
        pks_ii(fctx, 25641+79,  730, 0, 'strings_2')
        pks_ii(fctx, 25767+90,  137, 0, 'strings_1')

    if fctx.file_id=='pkzip1.00':
        pks_ii(fctx, 25692+72,  436,  5, 'reg_info')
        pks_ii(fctx, 26450+41,  726,  3, 'terms')
        pks_ii(fctx, 27760+100, 1368, 6, 'usage')
        pks_ii(fctx, 27945+60,  144,  4, 'intro')
        pks_ii(fctx, 28505+22,  137,  0, 'strings_1')
        pks_ii(fctx, 29605+104, 1173, 0, 'strings_2')

    if fctx.file_id=='pkzip1.01':
        pks_ii(fctx, 26195+81,  436,  5, 'reg_info')
        pks_ii(fctx, 26985+18,  726,  3, 'terms')
        pks_ii(fctx, 28357+15,  1368, 6, 'usage')
        pks_ii(fctx, 28416+99,  142,  4, 'intro')
        pks_ii(fctx, 28930+103, 137,  0, 'strings_1')
        pks_ii(fctx, 30373+31,  1188, 0, 'strings_2')

    if fctx.file_id=='pkzip1.01-IBM':
        pks_ii(fctx, 26003+81,  436,  5, 'reg_info')
        pks_ii(fctx, 26823+11,  749,  3, 'terms')
        pks_ii(fctx, 28113+49,  1327, 6, 'usage')
        pks_ii(fctx, 28289+16,  142,  4, 'intro')
        pks_ii(fctx, 30037+23,  1188, 0, 'strings_2')
        pks_ii(fctx, 30193+12,  145,  0, 'strings_1')

    if fctx.file_id=='pkzip1.01-OS/2-fam':
        pks_ii(fctx, 42863+9,   436,  5, 'reg_info')
        pks_ii(fctx, 43556+43,  726,  3, 'terms')
        pks_ii(fctx, 44905+63,  1368, 6, 'usage')
        pks_ii(fctx, 45071+48,  150,  4, 'intro')
        pks_ii(fctx, 48197+39,  1188, 0, 'strings_2')
        pks_ii(fctx, 48263+110, 137,  0, 'strings_1')

    if fctx.file_id=='pkzip1.01-OS/2-prot':
        pks_ii(fctx, 29462+98,  436,  5, 'reg_info')
        pks_ii(fctx, 30263+24,  726,  3, 'terms')
        pks_ii(fctx, 31637+19,  1368, 6, 'usage')
        pks_ii(fctx, 31762+43,  148,  4, 'intro')
        pks_ii(fctx, 34906+18,  1188, 0, 'strings_2')
        pks_ii(fctx, 35045+16,  137,  0, 'strings_1')

    if fctx.file_id=='pkzip1.02':
        pks_ii(fctx, 26283+41,  436,  5, 'reg_info')
        pks_ii(fctx, 26985+66,  726,  3, 'terms')
        pks_ii(fctx, 28379+41,  1368, 6, 'usage')
        pks_ii(fctx, 28462+101, 142,  4, 'intro')
        pks_ii(fctx, 29259+14,  145,  0, 'strings_1')
        pks_ii(fctx, 30379+90,  1193, 0, 'strings_2')

    if fctx.file_id=='pkzip1.10':
        pks_ii(fctx, 29261+103, 436,  5, 'reg_info')
        pks_ii(fctx, 29988+70,  693,  3, 'terms')
        pks_ii(fctx, 31399+89,  1429, 6, 'usage')
        pks_ii(fctx, 31627+36,  174,  4, 'intro')
        pks_ii(fctx, 31851+16,  145,  0, 'strings_1')
        pks_ii(fctx, 33075+56,  1233, 0, 'strings_2')

    if fctx.file_id=='pkzip1.10-export':
        pks_ii(fctx, 28040+28,  436,  5, 'reg_info')
        pks_ii(fctx, 28707+55,  693,  3, 'terms')
        pks_ii(fctx, 30130+20,  1387, 6, 'usage')
        pks_ii(fctx, 30224+100, 173,  4, 'intro')
        pks_ii(fctx, 30431+96,  145,  0, 'strings_1')
        pks_ii(fctx, 31767+12,  1233, 0, 'strings_2')

    if fctx.file_id=='pkzip1.10-IBM':
        pks_ii(fctx, 28134+14,  436,  5, 'reg_info')
        pks_ii(fctx, 28871+27,  749,  3, 'terms')
        pks_ii(fctx, 30269+17,  1387, 6, 'usage')
        pks_ii(fctx, 30457+3,   173,  4, 'intro')
        pks_ii(fctx, 30612+53,  145,  0, 'strings_1')
        pks_ii(fctx, 31787+112, 1233, 0, 'strings_2')

    if fctx.file_id=='pkzip2.04c':
        pks_ii(fctx, 52641-368,  1593, 0, 'strings_1')
        pks_ii(fctx, 53690-368,  152,  0, 'strings_2')
        pks_ii(fctx, 54438-368,  748,  0, 'strings_3')

    if fctx.file_id=='pkzip2.04c-reg':
        pks_ii(fctx, 52875+80,   1593, 0, 'strings_1')
        pks_ii(fctx, 53902+102,  152,  0, 'strings_2')
        pks_ii(fctx, 54676+76,   748,  0, 'strings_3')

    if fctx.file_id=='pkzip2.04e':
        pks_ii(fctx, 53749+30, 1707, 0, 'strings_1')
        pks_ii(fctx, 54941+89, 152,  0, 'strings_2')
        pks_ii(fctx, 55771+73, 814,  0, 'strings_3')

    if fctx.file_id=='pkzip2.04e-reg':
        pks_ii(fctx, 54479+30, 1707, 0, 'strings_1')
        pks_ii(fctx, 55671+89, 152,  0, 'strings_2')
        pks_ii(fctx, 56517+57, 814,  0, 'strings_3')

    if fctx.file_id=='pkzip2.04g':
        pks_ii(fctx, 53268+47, 1707, 0, 'strings_1')
        pks_ii(fctx, 54523+35, 152,  0, 'strings_2')
        pks_ii(fctx, 55368+4,  814,  0, 'strings_3')

    if fctx.file_id=='pkzip2.04g-swmkt':
        pks_ii(fctx, 53534+5,   1707, 0, 'strings_1')
        pks_ii(fctx, 54671+111, 152,  0, 'strings_2')
        pks_ii(fctx, 55519+77,  814,  0, 'strings_3')

    if fctx.file_id=='pkzip2.04g-reg':
        pks_ii(fctx, 54007+22, 1707, 0, 'strings_1')
        pks_ii(fctx, 55232+40, 152,  0, 'strings_2')
        pks_ii(fctx, 56031+55, 814,  0, 'strings_3')

    if fctx.file_id=='pkzip2.04g-reg-swmkt':
        pks_ii(fctx, 54027+50, 1707, 0, 'strings_1')
        pks_ii(fctx, 55252+68, 152,  0, 'strings_2')
        pks_ii(fctx, 56092+42, 814,  0, 'strings_3')

    if fctx.file_id=='pkzip2.04-reg-french':
        pks_ii(fctx, 55150+65, 1997, 0, 'strings_1')
        pks_ii(fctx, 55676+36, 192,  0, 'strings_2')
        pks_ii(fctx, 56562+36, 886,  0, 'strings_3')

    if fctx.file_id=='pkzip2.06-IBM':
        pks_ii(fctx, 63212+4,  1708, 0, 'strings_1')
        pks_ii(fctx, 63368+28, 152,  0, 'strings_2')
        pks_ii(fctx, 64172+38, 814,  0, 'strings_3')

    if fctx.file_id=='pkzip2.50':
        pks_ii(fctx, 64659+46, 2043, 0, 'strings_1')
        pks_ii(fctx, 64808+66, 152,  0, 'strings_2')
        pks_ii(fctx, 65717+67, 876,  0, 'strings_3')

    if fctx.file_id=='pkzip2.50-reg':
        pks_ii(fctx, 65747+24, 2043, 0, 'strings_1')
        pks_ii(fctx, 65915+25, 152,  0, 'strings_2')
        pks_ii(fctx, 66771+79, 876,  0, 'strings_3')

    if fctx.file_id=='pkunzip0.90':
        pks_ii(fctx, 14609+53,  438, 4, 'reg_info')
        pks_ii(fctx, 15311+102, 750, 5, 'terms')
        pks_ii(fctx, 16101+22,  709, 3, 'usage')
        pks_ii(fctx, 16179+87,  142, 6, 'intro')
        pks_ii(fctx, 16594+2,   142, 0, 'strings_1')
        pks_ii(fctx, 16999+93,  496, 0, 'strings_2')

    if fctx.file_id=='pkunzip0.92':
        pks_ii(fctx, 14729+93,  438, 4, 'reg_info')
        pks_ii(fctx, 15564+9,   750, 5, 'terms')
        pks_ii(fctx, 16219+64,  709, 3, 'usage')
        pks_ii(fctx, 16327+99,  142, 6, 'intro')
        pks_ii(fctx, 17045+83,  514, 0, 'strings_2')
        pks_ii(fctx, 17184+81,  137, 0, 'strings_1')

    if fctx.file_id=='pkunzip1.00':
        pks_ii(fctx, 17741+9,   438, 4, 'reg_info')
        pks_ii(fctx, 18449+32,  730, 5, 'terms')
        pks_ii(fctx, 19302+45,  865, 3, 'usage')
        pks_ii(fctx, 19426+64,  142, 6, 'intro')
        pks_ii(fctx, 19772+49,  137, 0, 'strings_1')
        pks_ii(fctx, 20380+64,  614, 0, 'strings_2')

    if fctx.file_id=='pkunzip1.01':
        pks_ii(fctx, 17601+197, 438, 3, 'reg_info')
        pks_ii(fctx, 18420+109, 730, 6, 'terms')
        pks_ii(fctx, 19363+32,  865, 4, 'usage')
        pks_ii(fctx, 19413+125, 142, 5, 'intro')
        pks_ii(fctx, 19776+87,  137, 0, 'strings_1')
        pks_ii(fctx, 20313+187, 614, 0, 'strings_2')

    if fctx.file_id=='pkunzip1.01-export':
        pks_ii(fctx, 17664+102, 438, 3, 'reg_info')
        pks_ii(fctx, 18491+6,   730, 6, 'terms')
        pks_ii(fctx, 19250+68,  820, 4, 'usage')
        pks_ii(fctx, 19383+78,  142, 5, 'intro')
        pks_ii(fctx, 19718+65,  137, 0, 'strings_1')
        pks_ii(fctx, 20336+84,  614, 0, 'strings_2')

    if fctx.file_id=='pkunzip1.01-IBM':
        pks_ii(fctx, 17732+98,  438, 3, 'reg_info')
        pks_ii(fctx, 18552+30,  730, 6, 'terms')
        pks_ii(fctx, 19327+76,  820, 4, 'usage')
        pks_ii(fctx, 19465+81,  142, 5, 'intro')
        pks_ii(fctx, 20317+45,  614, 0, 'strings_2')
        pks_ii(fctx, 20452+99,  145, 0, 'strings_1')

    if fctx.file_id=='pkunzip1.02':
        pks_ii(fctx, 18275+51,  438, 3, 'reg_info')
        pks_ii(fctx, 19021+36,  730, 6, 'terms')
        pks_ii(fctx, 19856+67,  865, 4, 'usage')
        pks_ii(fctx, 20055+11,  142, 5, 'intro')
        pks_ii(fctx, 20832+58,  614, 0, 'strings_2')
        pks_ii(fctx, 21031+48,  145, 0, 'strings_1')

    if fctx.file_id=='pkunzip1.02-export':
        pks_ii(fctx, 18234+76,  438, 3, 'reg_info')
        pks_ii(fctx, 18946+95,  730, 6, 'terms')
        pks_ii(fctx, 19856+6,   820, 4, 'usage')
        pks_ii(fctx, 19929+76,  142, 5, 'intro')
        pks_ii(fctx, 20782+44,  614, 0, 'strings_2')
        pks_ii(fctx, 20933+82,  145, 0, 'strings_1')

    if fctx.file_id=='pkunzip1.10':
        pks_ii(fctx, 19616+54,  438,  3, 'reg_info')
        pks_ii(fctx, 20291+77,  697,  6, 'terms')
        pks_ii(fctx, 21344+65,  1040, 4, 'usage')
        pks_ii(fctx, 21536+50,  177,  5, 'intro')
        pks_ii(fctx, 21683+114, 145,  0, 'strings_1')
        pks_ii(fctx, 22499+91,  772,  0, 'strings_2')

    if fctx.file_id=='pkunzip1.10-export':
        pks_ii(fctx, 18645+97,  438,  3, 'reg_info')
        pks_ii(fctx, 19344+96,  697,  6, 'terms')
        pks_ii(fctx, 20352+81,  992,  4, 'usage')
        pks_ii(fctx, 20546+64,  177,  5, 'intro')
        pks_ii(fctx, 20750+71,  145,  0, 'strings_1')
        pks_ii(fctx, 21504+98,  772,  0, 'strings_2')

    if fctx.file_id=='pkunzip2.04c':
        pks_ii(fctx, 33700+33,  713,  0, 'strings_1')
        pks_ii(fctx, 33936+54,  152,  0, 'strings_2')
        pks_ii(fctx, 34647+91,  748,  0, 'strings_3')

    if fctx.file_id=='pkunzip2.04e':
        pks_ii(fctx, 34399+30,  877,  0, 'strings_1')
        pks_ii(fctx, 34585+111, 152,  0, 'strings_2')
        pks_ii(fctx, 35428+82,  814,  0, 'strings_3')

    if fctx.file_id=='pkunzip2.04g':
        pks_ii(fctx, 34373+88,  877,  0, 'strings_1')
        pks_ii(fctx, 34588+94,  152,  0, 'strings_2')
        pks_ii(fctx, 35390+106, 814,  0, 'strings_3')

    if fctx.file_id=='pkunzip2.04g-swmkt':
        pks_ii(fctx, 34641+12,  877,  0, 'strings_1')
        pks_ii(fctx, 34859+15,  152,  0, 'strings_2')
        pks_ii(fctx, 35586+102, 814,  0, 'strings_3')

    if fctx.file_id=='pkunzip2.04g-reg':
        pks_ii(fctx, 35967+84,  877,  0, 'strings_1')
        pks_ii(fctx, 36175+97,  152,  0, 'strings_2')
        pks_ii(fctx, 37016+70,  814,  0, 'strings_3')

    if fctx.file_id=='pkunzip2.04g-reg-swmkt':
        pks_ii(fctx, 36007+32,  877,  0, 'strings_1')
        pks_ii(fctx, 36216+44,  152,  0, 'strings_2')
        pks_ii(fctx, 37031+43,  814,  0, 'strings_3')

    if fctx.file_id=='pkunzip2.04-reg-french':
        pks_ii(fctx, 37012+67,  1055, 0, 'strings_1')
        pks_ii(fctx, 37310+56,  192,  0, 'strings_2')
        pks_ii(fctx, 38155+97,  886,  0, 'strings_3')

    if fctx.file_id=='pkunzip2.50':
        pks_ii(fctx, 40417+21,  1458, 0, 'strings_1')
        pks_ii(fctx, 40569+37,  152,  0, 'strings_2')
        pks_ii(fctx, 41433+71,  876,  0, 'strings_3')

    if fctx.file_id=='zip2exe0.90':
        pks_ii(fctx, 5332+85,   857, 4, 'usage+terms')
        pks_ii(fctx, 5496+63,   141, 3, 'intro')
        pks_ii(fctx, 5607+5,    40,  0, 'strings_1')
        pks_ii(fctx, 5725+29,   142, 0, 'strings_2')

    if fctx.file_id=='zip2exe0.92':
        pks_ii(fctx, 5386+47,   857, 4, 'usage+terms')
        pks_ii(fctx, 5501+74,   141, 3, 'intro')
        pks_ii(fctx, 5508+120,  40,  0, 'strings_1')
        pks_ii(fctx, 5720+45,   137, 0, 'strings_2')

    if fctx.file_id=='zip2exe1.01':
        pks_ii(fctx, 5445+100, 857, 4, 'usage+terms')
        pks_ii(fctx, 5682+5,   141, 3, 'intro')
        pks_ii(fctx, 5794+45,  141, 0, 'strings_1')
        pks_ii(fctx, 5943+34,  137, 0, 'strings_2')

    if fctx.file_id=='zip2exe1.02':
        pks_ii(fctx, 5462+83,  857, 4, 'usage+terms')
        pks_ii(fctx, 5620+67,  141, 3, 'intro')
        pks_ii(fctx, 5796+43,  141, 0, 'strings_1')
        pks_ii(fctx, 5926+59,  145, 0, 'strings_2')

    if fctx.file_id=='zip2exe1.10':
        pks_ii(fctx, 4342+54,   140, 4, 'intro')
        pks_ii(fctx, 5060+78,   741, 3, 'usage+terms')
        # Note: Any strings inside the "sfx" objects are artifacts
        # from the embedded SFX modules, not strings used by zip2exe. They
        # should not be listed here.
        pks_eo(fctx, 8598-512,  2934,  'sfx_mini')
        pks_eo(fctx, 21382-512, 12784, 'sfx_standard')
        pks_ii(fctx, 21099+15,  234, 0, 'strings_1')
        pks_ii(fctx, 21162+97,  145, 0, 'strings_2')

    if fctx.file_id=='zip2exe1.10-export':
        pks_ii(fctx, 4355+41,   140, 4, 'intro')
        pks_ii(fctx, 5041+97,   741, 3, 'usage+terms')
        pks_eo(fctx, 8598-512,  2934,  'sfx_mini')
        pks_eo(fctx, 20620-512, 12022, 'sfx_standard')
        pks_ii(fctx, 20332+20,  234, 0, 'strings_1')
        pks_ii(fctx, 20445+52,  145, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.04c':
        pks_ii(fctx, 5028+72,  140, 4, 'intro')
        pks_ii(fctx, 5805+81,  784, 4, 'usage+terms')
        pks_eo(fctx, 21531-80,  15563, 'sfx_standard')
        pks_eo(fctx, 24534-80,  3002,  'sfx_mini')
        pks_ii(fctx, 24848+82,  476, 0, 'strings_1')
        pks_ii(fctx, 25145+109, 152, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.04c-reg':
        pks_ii(fctx, 5089+12,   141, 4, 'intro')
        pks_ii(fctx, 5878+8,    784, 4, 'usage+terms')
        pks_eo(fctx, 20910+120, 15142, 'sfx_standard')
        pks_eo(fctx, 23970+62,  3002,  'sfx_mini')
        pks_ii(fctx, 24439+69,  476, 0, 'strings_1')
        pks_ii(fctx, 24702+138, 152, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.04e':
        pks_ii(fctx, 23825+75,  140, 4, 'intro')
        pks_ii(fctx, 24657+31,  786, 4, 'usage+terms')
        pks_eo(fctx, 20825-80,  15769, 'sfx_standard')
        pks_eo(fctx, 23828-80,  3002,  'sfx_mini')
        pks_ii(fctx, 25154+12,  476, 0, 'strings_1')
        pks_ii(fctx, 25389+101, 152, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.04e-reg':
        pks_ii(fctx, 5087+30,   141, 4, 'intro')
        pks_ii(fctx, 5865+39,   786, 4, 'usage+terms')
        pks_eo(fctx, 21236+32,  15348, 'sfx_standard')
        pks_eo(fctx, 24194+76,  3002,  'sfx_mini')
        pks_ii(fctx, 24746+2,   476, 0, 'strings_1')
        pks_ii(fctx, 24986+94,  152, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.04g':
        pks_ii(fctx, 5033+83,   140, 4, 'intro')
        pks_ii(fctx, 5802+100,  784, 4, 'usage+terms')
        pks_eo(fctx, 21754-80,  15770, 'sfx_standard')
        pks_eo(fctx, 24756-80,  3002,  'sfx_mini')
        pks_ii(fctx, 25097+55,  476, 0, 'strings_1')
        pks_ii(fctx, 25369+107, 152, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.04g-swmkt':
        pks_ii(fctx, 5017+99,   140, 4, 'intro')
        pks_ii(fctx, 5897+5,    784, 4, 'usage+terms')
        pks_eo(fctx, 21758+133, 15987, 'sfx_standard')
        pks_eo(fctx, 24849+45,  3002,  'sfx_mini')
        pks_ii(fctx, 25356+14,  476, 0, 'strings_1')
        pks_ii(fctx, 25645+49,  152, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.04g-reg':
        pks_ii(fctx, 5087+30,   141,  4, 'intro')
        pks_ii(fctx, 5863+39,   784,  4, 'usage+terms')
        pks_eo(fctx, 21236+17,  15349, 'sfx_standard')
        pks_eo(fctx, 24143+113, 3002,  'sfx_mini')
        pks_ii(fctx, 24723+9,   476,  0, 'strings_1')
        pks_ii(fctx, 25009+55,  152,  0, 'strings_2')

    if fctx.file_id=='zip2exe2.04-reg-french':
        pks_ii(fctx, 5051+69,   144, 4, 'intro')
        pks_ii(fctx, 5950+19,   847, 4, 'usage+terms')
        pks_eo(fctx, 22194+70,  16280, 'sfx_standard')
        pks_eo(fctx, 25198+74,  3008,  'sfx_mini')
        pks_ii(fctx, 25720+92,  532, 0, 'strings_1')
        pks_ii(fctx, 26059+125, 192, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.50':
        pks_ii(fctx, 26435+11,   142, 4, 'intro')
        pks_ii(fctx, 27521+86,  1159, 4, 'usage+terms')
        pks_eo(fctx, 23248-96,  16768, 'sfx_standard')
        pks_eo(fctx, 26398-96,  3150,  'sfx_mini')
        pks_ii(fctx, 28671+47,  476, 0, 'strings_1')
        pks_ii(fctx, 28864+14,  152, 0, 'strings_2')

    if fctx.file_id=='zip2exe2.50-reg':
        pks_ii(fctx, 26538+84,   142,  4, 'intro')
        pks_ii(fctx, 27705+12,   1093, 4, 'usage+terms')
        pks_eo(fctx, 23234+95,   16945, 'sfx_standard')
        pks_eo(fctx, 26394+86,   3150,  'sfx_mini')
        pks_ii(fctx, 28753+77,   476,  0, 'strings_1')
        pks_ii(fctx, 28941+49,   152,  0, 'strings_2')

    if fctx.file_id=='pkzipfix0.92':
        pks_ii(fctx, 6840+102, 974, 3, 'usage+terms')
        pks_ii(fctx, 6978+78, 113, 5, 'intro')
        pks_ii(fctx, 7285+34, 81,  0, 'strings_1')
        pks_ii(fctx, 7381+81, 142, 0, 'strings_2')

    if fctx.file_id=='pkzipfix1.01':
        pks_ii(fctx, 7469+17, 974, 3, 'usage+terms')
        pks_ii(fctx, 7502+98, 113, 5, 'intro')
        pks_ii(fctx, 7804+58, 78,  0, 'strings_1')
        pks_ii(fctx, 7938+61, 137, 0, 'strings_2')

    if fctx.file_id=='pkzipfix1.10':
        pks_ii(fctx, 6944+69, 117, 3, 'intro')
        pks_ii(fctx, 7921+75, 982, 5, 'usage+terms')
        pks_ii(fctx, 8108+40, 138, 0, 'strings_1')
        pks_ii(fctx, 8255+38, 145, 0, 'strings_2')

    if fctx.file_id=='pkzipfix2.04c':
        pks_ii(fctx, 7407+56,  119,  4, 'intro')
        pks_ii(fctx, 8392+51,  979,  4, 'usage+terms')
        pks_ii(fctx, 8576+22,  138,  0, 'strings_1')
        pks_ii(fctx, 8649+103, 152,  0, 'strings_2')

    if fctx.file_id=='pkzipfix2.04e':
        pks_ii(fctx, 7410+69,  119,  4, 'intro')
        pks_ii(fctx, 8388+71,  979,  4, 'usage+terms')
        pks_ii(fctx, 8511+103, 138,  0, 'strings_1')
        pks_ii(fctx, 8720+54,  152,  0, 'strings_2')

    if fctx.file_id=='pkzipfix2.04g':
        pks_ii(fctx, 7402+77,  119,  4, 'intro')
        pks_ii(fctx, 8386+73,  979,  4, 'usage+terms')
        pks_ii(fctx, 8517+97,  138,  0, 'strings_1')
        pks_ii(fctx, 8725+47,  152,  0, 'strings_2')

    if fctx.file_id=='pkzipfix2.50':
        pks_ii(fctx, 8253+75,  120,  4, 'intro')
        pks_ii(fctx, 9356+32,  1058, 4, 'usage+terms')
        pks_ii(fctx, 9534+65,  189,  0, 'strings_1')
        pks_ii(fctx, 9731+21,  152,  0, 'strings_2')

    if fctx.file_id=='pkcfg2.04c-reg':
        pks_ii(fctx, 26034+19, 3297, 0, 'strings_1')

    if fctx.file_id=='pkcfg2.04e-reg':
        pks_ii(fctx, 26269+39, 3330, 0, 'strings_1')

    if fctx.file_id=='pkcfg2.04g-reg':
        pks_ii(fctx, 26303+7,  3330, 0, 'strings_1')

    if fctx.file_id=='pkcfg2.04-reg-french':
        pks_ii(fctx, 27270+56, 3702, 0, 'strings_1')

    if fctx.file_id=='pkzfind1.0':
        pks_ii(fctx, 6078+85,  1187, 3, 'usage+terms')
        pks_ii(fctx, 6225+84,  145,  5, 'intro')
        pks_ii(fctx, 6460+63,  197,  0, 'strings_1')
        pks_ii(fctx, 6571+95,  142,  0, 'strings_2')

    if fctx.file_id=='pkzfind1.1':
        pks_ii(fctx, 6216+22,  1198, 3, 'usage+terms')
        pks_ii(fctx, 6282+102, 145,  5, 'intro')
        pks_ii(fctx, 6522+77,  197,  0, 'strings_1')
        pks_ii(fctx, 6633+112, 145,  0, 'strings_2')

def detect_ext_exe(ctx, fctx, inf):
    #fctx.is_ext_exe = False
    reloc_pos = getu16_exeheader(ctx, fctx, 24)
    if reloc_pos!=64:
        return
    ext_hdr_pos = getu32_exeheader(ctx, fctx, 60)
    if ext_hdr_pos<64 or ext_hdr_pos>(fctx.file_size-4):
        return
    #print("epos:", ext_hdr_pos)

    inf.seek(ext_hdr_pos, 0)
    tmpbytes = inf.read(4)
    if tmpbytes[0:2]==b'NE':
        fctx.is_ext_exe = True

# Read the header and the code image into memory.
def pks_read_main2(ctx, fctx, inf):
    inf.seek(0, 2)
    fctx.file_size = inf.tell()
    inf.seek(0, 0)

    if fctx.file_size<64:
        fctx.errmsg = "Unsupported file"
        return

    fctx.exeheader = bytearray(inf.read(64))

    sig = getu16_exeheader(ctx, fctx, 0)
    if (sig!=0x5a4d and sig!=0x4d5a):
        fctx.errmsg = "Not an EXE file"
        return

    e_cblp = getu16_exeheader(ctx, fctx, 2)
    e_cp = getu16_exeheader(ctx, fctx, 4)

    e_cparhdr = getu16_exeheader(ctx, fctx, 8)
    fctx.codestart = e_cparhdr*16

    fctx.e_ip = getu16_exeheader(ctx, fctx, 20)
    e_cs = gets16_exeheader(ctx, fctx, 22)
    fctx.entrypoint_rel = 16*e_cs + fctx.e_ip # Relative to codestart

    if e_cblp==0:
        fctx.codeend = 512 * e_cp
    else:
        fctx.codeend = 512 * (e_cp-1) + e_cblp

    if fctx.codeend > fctx.file_size:
        fctx.codesize = fctx.file_size - fctx.codestart
        fctx.errmsg = "Truncated EXE file"
        return

    detect_ext_exe(ctx, fctx, inf)
    if fctx.is_ext_exe:
        fctx.codestart = 60
        fctx.codeend = fctx.file_size

    fctx.codesize = fctx.codeend - fctx.codestart
    if fctx.codesize<0:
        fctx.codesize = 0
    if fctx.codesize>1048576:
        fctx.codesize = 1048576

    inf.seek(fctx.codestart, 0);
    fctx.codeimage = bytearray(inf.read(fctx.codeend-fctx.codestart))

def pks_read_main(ctx, fctx, filename):
    try:
        inf = open(filename, "rb")
    except OSError:
        fctx.errmsg = "Can't read file"
        return

    pks_read_main2(ctx, fctx, inf)
    inf.close()

def pks_printstartl(ctx):
    if ctx.id_mode:
        return
    print(ctx.pfx, end='')

def pks_printstr(ctx, str):
    if ctx.id_mode:
        return
    print(str, end='')

def pks_printendl(ctx):
    if ctx.id_mode:
        return
    print('')

def pks_line(ctx, str):
    if ctx.id_mode:
        return
    pks_printstartl(ctx)
    pks_printstr(ctx, str)
    pks_printendl(ctx)

def pks_fingerprint(ctx, fctx):
    pks_line(ctx, f'code start: {fctx.codestart}')
    pks_line(ctx, f'code end: {fctx.codeend}')
    pks_line(ctx, f'code size: {fctx.codesize}')
    if fctx.codesize > default_nbytes_to_fingerprint:
        nbytes_to_fingerprint = default_nbytes_to_fingerprint
    else:
        nbytes_to_fingerprint = fctx.codesize

    # In real PKWARE files, after PKLITE decompression if needed, I've never
    # seen the entry point to be close to the end of the code image.
    # If it is, we assume it's caused by a patch added by a PKLITE decompressor
    # like DISLITE or UNP.
    # The purpose of such a patch is to replicate the "PSP signature" feature
    # of PKLITE, but that's not important. What's important is that, for small
    # files, it will mess up our fingerprinting scheme if we're not careful.
    if (fctx.entrypoint_rel < nbytes_to_fingerprint) and \
        (fctx.entrypoint_rel < fctx.codesize) and \
        (fctx.entrypoint_rel+20 >= fctx.codesize):
        pks_line(ctx, 'found likely %d-byte patch at end of code' % \
            (fctx.codesize-fctx.entrypoint_rel))
        nbytes_to_fingerprint = fctx.entrypoint_rel

    fctx.fingerprint = mycrc32(fctx.codeimage[0 : nbytes_to_fingerprint])
    pks_line(ctx, 'fingerprint: 0x%08x' % (fctx.fingerprint))

def pks_on_pklite_detected(ctx, fctx):
    pks_line(ctx, 'Note: This looks like a PKLITE-compressed file.')
    pks_line(ctx, '  It must be decompressed before it can be analyzed '+ \
        'with this script.')
    pks_line(ctx, '  Suggest using Deark, with "-opt execomp" option.')
    fctx.file_id2 = 'pklited'

def pks_on_other_execomp_detected(ctx, fctx, cmpname):
    # FIXME?: For a file that is recognized, the phrasing of this message,
    # combined with other messages, is not always elegant.
    # (One solution would be to never recognize such files.)
    pks_line(ctx, f'Note: This file uses executable compression ({cmpname}).')
    pks_line(ctx, '  It must be decompressed before it can be analyzed '+ \
        'with this script.')
    pks_line(ctx, '  (Most files of this type do not contain obfuscated '+ \
        'strings.)')
    fctx.file_id2 = 'execomp'

def pks_look_for_execomp(ctx, fctx):
    if len(fctx.codeimage) < 15:
        return
    if fctx.codeimage[0]==0xb8 and \
        fctx.codeimage[3]==0xba:
        if fctx.codeimage[6:15]==b'\x8c\xdb\x03\xd8\x3b\x1e\x02\x00\x73':
            pks_on_pklite_detected(ctx, fctx)
            return
        if fctx.codeimage[6:14]==b'\x05\x00\x00\x3b\x06\x02\x00\x73':
            pks_on_pklite_detected(ctx, fctx)
            return
        if fctx.codeimage[6:14]==b'\x05\x00\x00\x3b\x06\x02\x00\x72':
            pks_on_pklite_detected(ctx, fctx)
            return
    if fctx.codeimage[0]==0x50 and \
        fctx.codeimage[1]==0xb8 and \
        fctx.codeimage[4]==0xba:
        if fctx.codeimage[7:15]==b'\x05\x00\x00\x3b\x06\x02\x00\x72':
            pks_on_pklite_detected(ctx, fctx)
            return

    # For example, PKSFX files from PKZIP 1.10.
    if fctx.codeimage[0:16]==b'\xfc\x2e\x8c\x0e\x6f\x04\xa1\x02' + \
        b'\x00\x8c\xcb\x81\xc3\x00\x08\x3b':
        pks_on_other_execomp_detected(ctx, fctx, "old PKWARE method")
        return

    # Check for LZEXE
    if (fctx.entrypoint_rel+9 <= len(fctx.codeimage)) and ((fctx.e_ip==14) \
        or (fctx.e_ip==18)):
        teststr = b'\x06\x0e\x1f\x8b\x0e\x0c\x00\x8b'
        if fctx.codeimage[fctx.entrypoint_rel:fctx.entrypoint_rel+8] == \
            teststr:
            pks_on_other_execomp_detected(ctx, fctx, "LZEXE")
            return
        if fctx.codeimage[fctx.entrypoint_rel+1:fctx.entrypoint_rel+9] == \
            teststr:
            pks_on_other_execomp_detected(ctx, fctx, "LZEXE")
            return

    sigtest = fctx.exeheader[30:36]
    if sigtest==b'PKLITE' or sigtest==b'PKlite':
        pks_on_pklite_detected(ctx, fctx)
        return

def pks_find_file_id(ctx, fctx):
    found_flag = False
    check_for_execomp = True

    for i in range(len(ctx.knownfiles)):
        if found_flag:
            break
        if ctx.knownfiles[i].fingerprint == fctx.fingerprint:
            fctx.file_id = ctx.knownfiles[i].file_id
            found_flag = True
            check_for_execomp = False
            pks_line(ctx, f'file id: {fctx.file_id}')
            if ctx.knownfiles[i].warn1:
                pks_line(ctx, 'Warning: Support for this file is incomplete.')
            if ctx.knownfiles[i].warn2:
                pks_line(ctx, 'Warning: This file is recognized, but not supported.')
                check_for_execomp = True
            if ctx.knownfiles[i].warn3:
                pks_line(ctx, 'Warning: This file is recognized, but not known to '+ \
                    'contain obfuscated strings.')
                check_for_execomp = True

    if check_for_execomp:
        pks_look_for_execomp(ctx, fctx)

    if not found_flag:
        fctx.errmsg = 'Not a known file'

def getbyte_with_pos_and_key(ctx, fctx):
    b = getbyte_codeimage(ctx, fctx, fctx.pos)
    fctx.pos += 1
    b = b ^ fctx.key
    fctx.key = (fctx.key+0xff) & 0xff
    return b

def pks_decode_item(ctx, fctx, ii, s, convertNUL):
    fctx.pos = ii.endpos - ii.ilen
    fctx.key = ii.ilen & 0xff

    b0 = getbyte_with_pos_and_key(ctx, fctx)
    b1 = getbyte_with_pos_and_key(ctx, fctx)

    for i in range(ii.ilen):
        if ii.bshift==0:
            ob = b0
        else:
            ob = ((b0<<ii.bshift)&0xff) | (b1>>(8-ii.bshift))

        if ob==0x00 and convertNUL:
            ob=0x0a

        s.append(ob)
        b0 = b1

        b1 = getbyte_with_pos_and_key(ctx, fctx)

def pks_decode_and_print_string_item(ctx, fctx, ii):
    print(ctx.pfx+'item: %s (%d-%d,%d)' % (ii.item_id, ii.endpos, ii.ilen, \
        ii.bshift))
    s = bytearray()
    pks_decode_item(ctx, fctx, ii, s, True)
    print(s.decode(encoding='cp437'))

def pks_print_decoded_file(ctx, fctx, key, bshift):
    s = bytearray()
    fctx.pos = 0
    s_pos = fctx.pos
    fctx.key = key
    s_key = fctx.key

    b0 = getbyte_with_pos_and_key(ctx, fctx)
    b1 = getbyte_with_pos_and_key(ctx, fctx)

    for i in range(fctx.codeend-fctx.codestart-10):
        if bshift==0:
            ob = b0
        else:
            ob = ((b0<<bshift)&0xff) | (b1>>(8-bshift))

        if (ob>=32 and ob<=126):
            s.append(ob)
            if len(s)>=100:
                print("%d+%d %s" % (s_pos, s_key, s.decode(encoding='cp437')))
                s.clear()
                s_pos = fctx.pos
                s_key = fctx.key

        b0 = b1
        b1 = getbyte_with_pos_and_key(ctx, fctx)

    print(s.decode(encoding='cp437'))

def pks_decode_blob_to_file(ctx, fctx, ii):
    print(ctx.pfx+'embedded object: %s (%d-%d,%d)' % (ii.item_id, ii.endpos, \
        ii.ilen, ii.bshift))
    s = bytearray()
    pks_decode_item(ctx, fctx, ii, s, False)
    print(ctx.pfx+'Writing', ii.filename)
    outf = open(ii.filename, "wb")
    outf.write(s)
    outf.close()

def pks_process_strings(ctx, fctx):
    for i in range(len(fctx.items)):
        pks_decode_and_print_string_item(ctx, fctx, fctx.items[i])

    if len(fctx.embedded_objects)>0 and not ctx.want_embedded_objects:
        pks_line(ctx, 'This file has embedded objects. Use -e to extract them.')

def usage():
    print('usage: pkstrings.py [options] <infile>')
    print('       pkstrings.py -i [options] <infile...>')
    print('Options:')
    print(' -i: ID-only mode')
    print(' -e: Extract embedded objects')

def pks_process_embedded_objects(ctx, fctx):
    for ii in fctx.embedded_objects:
        pks_decode_blob_to_file(ctx, fctx, ii)

def pks_print_oneline_output(ctx, fctx, filename):
    if hasattr(fctx, 'fingerprint'):
        x = fctx.fingerprint
    else:
        x = 0
    print('%08x' % (x), end='')
    print(f'|fn={filename}', end='')

    if hasattr(fctx, 'codesize'):
        x = fctx.codesize
    else:
        x = 0
    print('|sz=%d' % (x), end='')

    if hasattr(fctx, 'file_id'):
        x = fctx.file_id
    elif hasattr(fctx, 'file_id2'):
        x = fctx.file_id2
    elif fctx.errmsg!="":
        x = fctx.errmsg
    else:
        x = '?'
    print(f'|id={x}', end='')

    print('')

def pks_process_file(ctx, fctx, filename):
    pks_init_knownfiles(ctx)

    if fctx.errmsg=='':
        pks_read_main(ctx, fctx, filename)

    if fctx.errmsg=='':
        pks_fingerprint(ctx, fctx)

    if fctx.errmsg=='':
        pks_find_file_id(ctx, fctx)

    if ctx.id_mode:
        pks_print_oneline_output(ctx, fctx, filename)

    if (not ctx.id_mode) and fctx.errmsg=='':
        pks_init_items(ctx, fctx)

    if (not ctx.id_mode) and fctx.errmsg=='' and not ctx.want_embedded_objects:
        pks_process_strings(ctx, fctx)

    if (not ctx.id_mode) and fctx.errmsg=='' and ctx.want_embedded_objects:
        pks_process_embedded_objects(ctx, fctx)

def pks_scan_1test(ctx, fctx, startkey, bshift):
    print(ctx.pfx+'TEST', startkey, bshift)
    pks_print_decoded_file(ctx, fctx, startkey, bshift)

def pks_scan_file(ctx, fctx, filename):
    pks_read_main(ctx, fctx, filename)
    if fctx.errmsg!='':
        return

    for sh in range(8):
        for key in range(256):
            pks_scan_1test(ctx, fctx, key, sh)

def main():
    ctx = context()
    ctx.pfx = '### '
    ctx.want_scan = False
    ctx.id_mode = False
    ctx.want_embedded_objects = False
    infilenames = []

    for a1 in range(1, len(sys.argv)):
        arg = sys.argv[a1]
        if arg[0:1]=='-':
            if arg=='-scan':
                ctx.want_scan = True
            elif arg=='-i':
                ctx.id_mode = True
            elif arg=='-e':
                ctx.want_embedded_objects = True
            else:
                print(f'Unknown option {arg}')
                return
            continue
        infilenames.append(arg)

    if ctx.id_mode:
        ctx.want_scan = False
        ctx.want_embedded_objects = False

    if len(infilenames)!=1 and not ctx.id_mode:
        usage()
        return

    for fn in infilenames:
        fctx = file_context(ctx)

        if ctx.want_scan:
            pks_scan_file(ctx, fctx, fn)
        else:
            pks_process_file(ctx, fctx, fn)

        if fctx.errmsg!='':
            pks_line(ctx, f'Error: {fctx.errmsg}')

main()
