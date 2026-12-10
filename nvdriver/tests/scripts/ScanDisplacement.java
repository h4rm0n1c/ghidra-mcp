// Read-only. Lists every instruction whose memory operand uses a given displacement,
// using Ghidra's analysed instruction operands instead of byte patterns, so every
// encoding (REX prefixes, ModRM forms, imm32 stores) is covered.
//
// Arguments: <displacement> [limit]
//   displacement  hex or decimal, for example 0x470
//   limit         maximum matches to print (default 500)
//
// Output, one line per match (tab-separated):
//   address  function  kind  instruction  [call_via=<address>:<thunk>]
// kind is one of:
//   call           CALL through [reg + displacement]
//   indirect_call  load followed, within 8 instructions, by a call to an
//                  __x86_indirect_thunk_* retpoline (the usual kernel indirect call)
//   write          MOV-family instruction whose destination is the memory operand
//   read           any other use of the memory operand
//@category nvdriver

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;

public class ScanDisplacement extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("usage: ScanDisplacement <displacement> [limit]");
            return;
        }
        long displacement = Long.decode(args[0]);
        int limit = args.length > 1 ? Integer.parseInt(args[1]) : 500;
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        int matches = 0;
        while (it.hasNext() && matches < limit && !monitor.isCancelled()) {
            Instruction ins = it.next();
            for (int i = 0; i < ins.getNumOperands(); i++) {
                if ((ins.getOperandType(i) & OperandType.DYNAMIC) == 0) {
                    continue;
                }
                boolean hit = false;
                for (Object o : ins.getOpObjects(i)) {
                    if (o instanceof Scalar && ((Scalar) o).getSignedValue() == displacement) {
                        hit = true;
                    }
                }
                if (!hit) {
                    continue;
                }
                String mnemonic = ins.getMnemonicString().toUpperCase();
                String kind;
                String via = "";
                if (mnemonic.startsWith("CALL")) {
                    kind = "call";
                } else if (i == 0 && mnemonic.startsWith("MOV")) {
                    kind = "write";
                } else {
                    kind = "read";
                    Instruction next = ins.getNext();
                    for (int k = 0; k < 8 && next != null; k++, next = next.getNext()) {
                        if (!next.getMnemonicString().toUpperCase().startsWith("CALL")) {
                            continue;
                        }
                        Address[] flows = next.getFlows();
                        String name = "";
                        if (flows != null && flows.length > 0) {
                            Function f = getFunctionAt(flows[0]);
                            if (f == null && currentProgram.getSymbolTable().getPrimarySymbol(flows[0]) != null) {
                                name = currentProgram.getSymbolTable().getPrimarySymbol(flows[0]).getName();
                            } else if (f != null) {
                                name = f.getName();
                            }
                        }
                        if (name.startsWith("__x86_indirect_thunk")) {
                            kind = "indirect_call";
                            via = "\tcall_via=" + next.getMinAddress() + ":" + name;
                        }
                        break;
                    }
                }
                Function fn = getFunctionContaining(ins.getMinAddress());
                println(ins.getMinAddress() + "\t" + (fn == null ? "?" : fn.getName()) + "\t"
                        + kind + "\t" + ins + via);
                matches++;
                break;
            }
        }
        println("matches=" + matches + (matches >= limit ? " (limit reached)" : ""));
    }
}
