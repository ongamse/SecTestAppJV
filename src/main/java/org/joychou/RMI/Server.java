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
            // Restrict deserialization in the RMI registry to the types it legitimately needs
            // (must be set before the registry is created); reject everything else.
            System.setProperty("sun.rmi.registry.registryFilter",
                    "maxdepth=5;java.lang.String;java.lang.Number;java.rmi.Remote;"
                            + "java.lang.reflect.Proxy;java.rmi.server.UnicastRef;"
                            + "java.rmi.server.RMIClientSocketFactory;"
                            + "java.rmi.server.RMIServerSocketFactory;"
                            + "java.rmi.activation.ActivationID;java.rmi.server.UID;!*");
            // Never load remote classes from a codebase.
            System.setProperty("java.rmi.server.useCodebaseOnly", "true");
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

