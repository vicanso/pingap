use glob::glob;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use substring::Substring;
use toml::Value;

#[derive(Serialize, Deserialize, Debug)]
pub struct Cargo {
    package: Package,
    dependencies: HashMap<String, Value>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Package {
    name: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let prefix = "pingap-";
    let mut deps = HashMap::new();
    for entry in glob(&format!("{prefix}*/Cargo.toml"))? {
        let e = entry?;
        let data = fs::read_to_string(e)?;
        let c = toml::from_str::<Cargo>(&data)?;
        let package_name = c.package.name;
        let mut modules: Vec<String> = vec![];
        for name in c.dependencies.keys() {
            if !name.starts_with(prefix) {
                continue;
            }
            modules.push(name.substring(prefix.len(), name.len()).to_string());
        }

        deps.insert(
            package_name
                .substring(prefix.len(), package_name.len())
                .to_string(),
            modules,
        );
    }
    let mut arr = vec![];
    let mut entries: Vec<(String, Vec<String>)> = deps.into_iter().collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, mut modules) in entries {
        if modules.is_empty() {
            continue;
        }
        modules.sort();
        for module in &modules {
            arr.push(format!("    {name} --> {module}"));
        }
        arr.push(String::new());
    }

    let mermaid = format!(
        r#"```mermaid
graph TD
{}```"#,
        arr.join("\n")
    );
    let re = Regex::new(r#"```mermaid[\s\S]*?```"#)?;
    let file = "docs/modules.md";
    let mut content = fs::read_to_string(file)?;
    content = re.replace(&content, &mermaid).to_string();
    fs::write(file, content)?;
    Ok(())
}
