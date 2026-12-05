#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Inspect PE mitigations and measure CET/CFG toolchain capabilities separately."""
import argparse
import json
from pathlib import Path
import struct
import subprocess


def inspect(path, require_cfg=False, require_cet=False):
    data = Path(path).read_bytes()
    offset = struct.unpack_from('<I', data, 60)[0]
    if data[:2] != b'MZ' or data[offset:offset+4] != b'PE\0\0':
        raise ValueError('Expected PE image')
    machine, count = struct.unpack_from('<HH', data, offset+4)
    size = struct.unpack_from('<H', data, offset+20)[0]
    optional = offset+24
    if machine != 0x8664 or struct.unpack_from('<H', data, optional)[0] != 0x20b:
        raise ValueError('Expected x64 PE32+')
    sections = [struct.unpack_from('<IIII', data, optional+size+i*40+8) for i in range(count)]
    def raw(rva):
        for virtual_size, base, length, pointer in sections:
            if base <= rva < base+max(virtual_size, length): return pointer+rva-base
        raise ValueError('Unmapped PE directory')
    flags = struct.unpack_from('<H', data, optional+70)[0]
    result = dict(path=str(path), aslr=bool(flags&0x40), nx=bool(flags&0x100),
                  high_entropy=bool(flags&0x20), cfg_header=bool(flags&0x4000), cfg_targets=0, cet_compatible=False)
    cfg, cfg_size = struct.unpack_from('<II', data, optional+112+80)
    if cfg and cfg_size >= 148:
        p = raw(cfg)
        result['cfg_targets'] = struct.unpack_from('<Q', data, p+136)[0]
        result['cfg_instrumented'] = bool(struct.unpack_from('<I', data, p+144)[0]&0x100)
    debug, debug_size = struct.unpack_from('<II', data, optional+112+48)
    if debug:
        for p in range(raw(debug), raw(debug)+debug_size, 28):
            typ, length, address, pointer = struct.unpack_from('<4I', data, p+12)
            if typ == 20 and length >= 4:
                result['cet_compatible'] = bool(struct.unpack_from('<I', data, pointer)[0]&1)
    if not all(result[k] for k in ('aslr','nx','high_entropy')):
        raise ValueError('Missing ASLR/NX/high-entropy ASLR: '+str(result))
    if require_cfg and not (result['cfg_header'] and result.get('cfg_instrumented') and result['cfg_targets']):
        raise ValueError('Missing CFG instrumentation/table: '+str(result))
    if require_cet and not result['cet_compatible']:
        raise ValueError('Missing CET compatibility marker')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--cli', type=Path, required=True)
    parser.add_argument('--circl', type=Path, required=True)
    parser.add_argument('--require-cet', action='store_true')
    parser.add_argument('--inspect-only', action='store_true', help='Verify copied package binaries without compiler probes')
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    out = args.report.parent
    out.mkdir(parents=True, exist_ok=True)
    report = dict(status='failed')
    try:
        binaries = [inspect(args.core, True, args.require_cet), inspect(args.cli, True, args.require_cet), inspect(args.circl)]
        if args.inspect_only:
            report = dict(status='passed', binaries=binaries)
            print(json.dumps(report,indent=2))
            return
        source = out/'cet-probe.cpp'
        source.write_text('#include <windows.h>\n#include <cstdio>\nint main(){ PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY p={}; BOOL ok=GetProcessMitigationPolicy(GetCurrentProcess(),ProcessUserShadowStackPolicy,&p,sizeof(p)); std::printf("{\\"query_supported\\":%s,\\"shadow_stack_enabled\\":%s}\\n",ok?"true":"false",ok&&p.EnableUserShadowStack?"true":"false"); return 0; }\n')
        executable = out/'cet-probe.exe'
        subprocess.run(['cl.exe','/nologo','/MD','/GS','/sdl','/guard:cf','/EHsc',str(source),
                        '/Fo'+str(out/'cet-probe.obj'),'/Fe'+str(executable),'/link','/DYNAMICBASE',
                        '/HIGHENTROPYVA','/NXCOMPAT','/GUARD:CF','/CETCOMPAT'],check=True)
        cet_probe = inspect(executable, False, True)
        policy = json.loads(subprocess.check_output([str(executable.resolve())], text=True))
        c_source = out/'cfg-probe.c'
        c_source.write_text('int probe(void) { return 0; }\n')
        cfg = subprocess.run(['gcc','-mguard=cf','-c',str(c_source),'-o',str(out/'cfg-probe.o')],capture_output=True,text=True)
        report = dict(status='passed', binaries=binaries, cet_compiler_marker_verified=cet_probe['cet_compatible'],
                      cet_process_policy=policy, mingw_c_cfg_flag_accepted=cfg.returncode==0,
                      circl_exception='Go native code is not CFG-instrumented by CGO C compiler flags; do not mark it protected',
                      cet_acceptance='Compiler/image marker verified; full mixed-runtime enforcement acceptance remains separate')
    except Exception as error:
        report['error'] = str(error)
        raise
    finally:
        args.report.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__ == '__main__': main()
