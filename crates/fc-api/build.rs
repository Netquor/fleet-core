fn main() {
    let proto = "../../proto/fleetcore/v1/fleetcore.proto";
    println!("cargo:rerun-if-changed={proto}");
    println!("cargo:rerun-if-changed=build.rs");
    connectrpc_build::Config::new()
        .files(&[proto])
        .includes(&["../../proto"])
        .include_file("_connectrpc.rs")
        .compile()
        .unwrap();
}
