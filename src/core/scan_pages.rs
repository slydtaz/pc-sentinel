//! Paginas de resultado das verificacoes de jogo.
//!
//! Cada verificacao concluida vira **uma pagina** (aba) na aba Jogos: assim
//! varios scans simultaneos nao sobrescrevem o resultado um do outro e o
//! usuario consegue voltar para um relatorio anterior.
//!
//! A logica aqui e **pura** (sem I/O, sem UI): adicionar, selecionar, fechar e
//! o limite de paginas ficam testados sem abrir o app.

/// Quantas paginas de resultado sao mantidas (as mais antigas sao descartadas).
pub const MAX_PAGES: usize = 12;

/// Uma pagina de resultado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    /// Id do scan (identifica a verificacao).
    pub id: String,
    /// Nome do alvo verificado (jogo).
    pub title: String,
    /// Veredito em texto curto (para o selo da aba).
    pub verdict: String,
    /// Quando o scan terminou (texto curto).
    pub when: String,
    /// A carga util (relatorio + caminhos dos arquivos).
    pub payload: T,
}

/// Lista de paginas com uma pagina selecionada.
#[derive(Debug, Clone, Default)]
pub struct Pages<T> {
    items: Vec<Page<T>>,
    at: usize,
}

impl<T> Pages<T> {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            at: 0,
        }
    }

    /// Quantas paginas existem.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Nenhuma pagina?
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Todas as paginas (na ordem em que foram adicionadas).
    pub fn items(&self) -> &[Page<T>] {
        &self.items
    }

    /// A pagina exibida.
    pub fn current(&self) -> Option<&Page<T>> {
        self.items.get(self.at)
    }

    /// A pagina exibida (mutavel).
    pub fn current_mut(&mut self) -> Option<&mut Page<T>> {
        self.items.get_mut(self.at)
    }

    /// Indice da pagina exibida.
    pub fn index(&self) -> usize {
        self.at
    }

    /// Adiciona uma pagina e passa a exibi-la.
    ///
    /// Se ja existir uma pagina com o mesmo id, ela e substituida (sem
    /// duplicar). Ao passar do limite, a pagina mais antiga e descartada.
    pub fn push(&mut self, page: Page<T>) {
        if let Some(i) = self.items.iter().position(|p| p.id == page.id) {
            self.items[i] = page;
            self.at = i;
            return;
        }
        self.items.push(page);
        if self.items.len() > MAX_PAGES {
            // A mais antiga sai; a recem-adicionada continua selecionada.
            self.items.remove(0);
        }
        self.at = self.items.len() - 1;
    }

    /// Seleciona uma pagina pelo indice.
    pub fn select(&mut self, idx: usize) -> bool {
        if idx < self.items.len() {
            self.at = idx;
            true
        } else {
            false
        }
    }

    /// Procura (e seleciona) a pagina com o id informado.
    pub fn select_by_id(&mut self, id: &str) -> bool {
        match self.items.iter().position(|p| p.id == id) {
            Some(i) => {
                self.at = i;
                true
            }
            None => false,
        }
    }

    /// Fecha (remove) uma pagina pelo indice.
    pub fn close(&mut self, idx: usize) -> bool {
        if idx >= self.items.len() {
            return false;
        }
        self.items.remove(idx);
        if self.items.is_empty() {
            self.at = 0;
        } else if idx < self.at {
            self.at -= 1;
        } else if idx == self.at {
            self.at = self.at.min(self.items.len() - 1);
        }
        true
    }

    /// Remove todas as paginas.
    pub fn clear(&mut self) {
        self.items.clear();
        self.at = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(id: &str) -> Page<&'static str> {
        Page {
            id: id.to_string(),
            title: format!("Jogo {id}"),
            verdict: "Limpo".to_string(),
            when: "12:00".to_string(),
            payload: "payload",
        }
    }

    #[test]
    fn adicionar_seleciona_e_dedup_por_id() {
        let mut p: Pages<&'static str> = Pages::new();
        assert!(p.is_empty());
        p.push(page("a"));
        p.push(page("b"));
        assert_eq!(p.len(), 2);
        assert_eq!(p.index(), 1, "a ultima adicionada fica selecionada");
        // Mesmo id: substitui (nao duplica).
        let mut m = page("b");
        m.title = "Jogo b (novo)".to_string();
        p.push(m);
        assert_eq!(p.len(), 2);
        assert_eq!(p.index(), 1);
        assert_eq!(p.current().unwrap().title, "Jogo b (novo)");
    }

    #[test]
    fn seleciona_e_fecha_paginas() {
        let mut p: Pages<&'static str> = Pages::new();
        for id in ["a", "b", "c"] {
            p.push(page(id));
        }
        assert!(p.select(0));
        assert_eq!(p.index(), 0);
        assert!(!p.select(9), "indice fora da lista e ignorado");
        assert!(p.select_by_id("c"));
        assert_eq!(p.index(), 2);
        assert!(!p.select_by_id("zzz"));
        // Fecha a do meio: a selecao anda junto.
        assert!(p.close(1));
        assert_eq!(p.len(), 2);
        assert_eq!(p.items()[0].id, "a");
        assert_eq!(p.items()[1].id, "c");
        // Fecha a ultima (a selecionada): fica na anterior.
        assert!(p.close(1));
        assert_eq!(p.len(), 1);
        assert_eq!(p.index(), 0);
        // Fecha a ultima que sobra: fica vazio.
        assert!(p.close(0));
        assert!(p.is_empty());
        assert_eq!(p.index(), 0);
        assert!(p.current().is_none());
    }

    #[test]
    fn limite_de_paginas_descarta_a_mais_antiga() {
        let mut p: Pages<&'static str> = Pages::new();
        for i in 0..MAX_PAGES + 3 {
            p.push(page(&format!("s{i}")));
        }
        assert_eq!(p.len(), MAX_PAGES);
        // A mais antiga foi descartada; a recem-adicionada continua no fim.
        assert_eq!(p.items()[0].id, "s3");
        assert_eq!(p.current().unwrap().id, format!("s{}", MAX_PAGES + 2));
    }
}
