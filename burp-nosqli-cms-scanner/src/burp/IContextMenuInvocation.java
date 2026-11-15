package burp;

import java.awt.event.InputEvent;

public interface IContextMenuInvocation {
    InputEvent getInputEvent();
    byte getInvocationContext();
    int[] getSelectionBounds();
    IHttpRequestResponse[] getSelectedMessages();
    IScanIssue[] getSelectedIssues();
}
