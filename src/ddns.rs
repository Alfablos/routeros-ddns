use crate::routeros::{ROSAuth, ROSClient};

pub struct DDNS {
    routeros_client: ROSClient,
    config: config::Config
}

impl DDNS {
    pub fn new(config: config::Config) -> Result<Self, String> {
        let routeros_auth = ROSAuth::new(
            config.get_string("routeros_endpoint")
                .map_err(|e| e.to_string())?,
            config.get_string("routeros_username")
                .map_err(|e| e.to_string())?,
            config.get_string("routeros_password")
                .map_err(|e| e.to_string())?,
        );

        let routeros_client = ROSClient::try_from(routeros_auth)
            .map_err(|e| e.to_string())?;
        
        Ok(Self { routeros_client, config })
    }
    // 
    // pub async fn query_interfaces(&self) -> Result<Vec<String>, String> {
    //     let router_interfaces: Vec<ROSInterface> = self.routeros_client
    //         .get_interfaces()
    //         .await?
    //         .into_iter()
    //         .collect();
    //     
    //     let involved_interface_names = self.config
    //         .get_table("interface_mappings").unwrap();
    //     let involved_interface_names = involved_interface_names
    //         .keys();
    //     
    //     let mut involved_interfaces: Vec<&ROSInterface> = Vec::with_capacity(involved_interface_names.len());
    //     
    //     for ifname in involved_interface_names {
    //         // Complexity O(n^2)
    //         let matched_interface = router_interfaces.iter().find(|iface| iface.name() == ifname);
    //         if matched_interface.is_none() {
    //             return Err(format!("Interface {} not found on the router", ifname))
    //         };
    //         
    //         let matched_interface = matched_interface.unwrap();
    //         if ! matched_interface.is_available() {
    //             return Err(format!("Interface {} is not enabled or is not running on the router", ifname))
    //         }
    //         involved_interfaces.push(matched_interface);
    //     }
    //     
    //     
    //     
    //     Ok(vec![])
    // }
    // 
    async fn validate_interfaces(&self, involved: &Vec<String>) -> Result<(), String> {
        // 1. interface is available (not disabled and running)
        // 2. involved interfaces are a subset of available interfaces

        
        
        Ok(())
    }
    // async fn test(&self) {
    //     let interfaces = self.routeros_client.get_interfaces()
    //         .await.unwrap();
    // 
    //     interfaces.into_iter()
    //         .for_each(|i| {
    //             i.get_ddns_in_comment()
    //                 .unwrap()
    //                 .into_iter()
    //                 .for_each(|ddns_line| println!("{}", ddns_line));
    //             // let mut line = String::new();
    //             // write!(&mut line, "| Id: {} ", i.id()).unwrap();
    //             // write!(&mut line, "Name: {}", i.name()).unwrap();
    //             // if let Some(comment) = i.comment() {
    //             //     write!(&mut line, " Comment: {}", comment).unwrap();
    //             // }
    //             // println!("{}", line);
    //         });
    // }
}