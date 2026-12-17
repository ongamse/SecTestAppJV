package org.joychou.RMI;

import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.UnicastRemoteObject;



public class Server implements Hello {

    public String sayHello() {
        return "Hello Word!";
    }

    public static void main(String args[]) {

        try {
            // Never load classes from a remote codebase, and restrict what the registry will deserialize.
            System.setProperty("java.rmi.server.useCodebaseOnly", "true");
            System.setProperty("sun.rmi.registry.registryFilter",
                    "java.lang.String;java.rmi.Remote;java.rmi.server.RemoteObject;java.rmi.server.RemoteRef;"
                            + "java.rmi.server.UnicastRemoteObject;java.rmi.activation.ActivationID;"
                            + "java.rmi.server.UID;java.rmi.server.ObjID;java.lang.reflect.Proxy;"
                            + "sun.rmi.server.UnicastRef;sun.rmi.server.Activation$ActivationSystemImpl_Stub;"
                            + "org.joychou.RMI.*;!*");
            Server obj = new Server();
            Hello stub = (Hello) UnicastRemoteObject.exportObject(obj, 0);
            LocateRegistry.createRegistry(1099);
            Registry registry = LocateRegistry.getRegistry();
            registry.bind("Hello", stub);
            System.out.println("绑定1099端口成功");
        } catch (Exception e) {
            System.err.println("Server exception: " + e.toString());
            e.printStackTrace();
        }
    }
}

