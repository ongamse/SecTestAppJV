package org.joychou.RMI;

import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.UnicastRemoteObject;



public class Server implements Hello {

    public String sayHello() {
        return "Hello Word!";
    }

    /**
     * Restrict deserialization by the RMI registry and DGC to the types they legitimately need,
     * so a malicious client cannot send gadget objects to the registry on port 1099.
     */
    static void configureSerialFilters() {
        System.setProperty("sun.rmi.registry.registryFilter",
                "java.lang.String;java.lang.Number;java.lang.reflect.Proxy;java.rmi.Remote;"
                        + "java.rmi.server.RemoteObject;java.rmi.server.RemoteObjectInvocationHandler;"
                        + "java.rmi.server.UnicastRemoteObject;java.rmi.server.ObjID;java.rmi.server.UID;"
                        + "java.rmi.server.RMIClientSocketFactory;java.rmi.server.RMIServerSocketFactory;"
                        + "java.rmi.activation.ActivationID;sun.rmi.server.UnicastRef;sun.rmi.server.UnicastRef2;"
                        + "sun.rmi.transport.LiveRef;sun.rmi.transport.tcp.TCPEndpoint;"
                        + "org.joychou.RMI.Hello;!*");
        System.setProperty("sun.rmi.transport.dgcFilter",
                "java.rmi.server.ObjID;java.rmi.server.UID;java.rmi.dgc.VMID;java.rmi.dgc.Lease;!*");
    }

    public static void main(String args[]) {

        configureSerialFilters();
        try {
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

