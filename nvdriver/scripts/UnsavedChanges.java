// Read-only. Says whether the open program has unsaved changes and lists the transactions since it was opened, newest first.
//@category nvdriver

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;

public class UnsavedChanges extends GhidraScript {
    @Override
    public void run() throws Exception {
        DomainFile file = currentProgram.getDomainFile();
        println("changed=" + currentProgram.isChanged() + " file=" + file.getPathname());
        for (String name : currentProgram.getAllUndoNames()) {
            println("transaction: " + name);
        }
    }
}
