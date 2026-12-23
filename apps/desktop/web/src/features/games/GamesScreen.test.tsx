import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ToastProvider, TooltipProvider } from '../../components/ui';
import { TasksProvider, ThemeProvider } from '../../app/providers';
import { GamesScreen } from './GamesScreen';

function renderGames() {
  return render(
    <ThemeProvider>
      <ToastProvider>
        <TooltipProvider>
          <TasksProvider>
            <GamesScreen />
          </TasksProvider>
        </TooltipProvider>
      </ToastProvider>
    </ThemeProvider>,
  );
}

describe('GamesScreen', () => {
  it('mostra o relatório real do scan e permite aceitar um achado como falso positivo', async () => {
    renderGames();

    await waitFor(() => expect(screen.getAllByText('ULTRAKILL').length).toBeGreaterThan(0));

    // Seleciona o resultado Suspeito (segundo na lista de scans).
    const suspectTab = screen
      .getAllByRole('button', { name: /ULTRAKILL/ })
      .find((button) => button.hasAttribute('aria-pressed'));
    expect(suspectTab).toBeDefined();
    fireEvent.click(suspectTab as HTMLElement);

    await waitFor(() =>
      expect(screen.getByText(/Regra de persistência em binário assinado/i)).toBeInTheDocument(),
    );
    expect(screen.getByText(/PE assinado com extensão incomum/i)).toBeInTheDocument();
    expect(screen.getByText(/falso positivo aceito/i)).toBeInTheDocument();

    const acceptButton = screen.getByRole('button', { name: /Aceitar como falso positivo/i });
    fireEvent.click(acceptButton);

    await waitFor(() =>
      expect(screen.getByText(/Falso positivo aceito/i)).toBeInTheDocument(),
    );
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: /Aceitar como falso positivo/i })).not.toBeInTheDocument(),
    );

    // As abas usam o relatório real (não mais texto placeholder).
    // O Radix Tabs ativa a aba no mousedown (clique sintético só não basta).
    const selectTab = (label: RegExp) => {
      const tab = screen.getByRole('tab', { name: label });
      fireEvent.mouseDown(tab, { button: 0 });
      fireEvent.focus(tab);
    };

    selectTab(/VirusTotal/i);
    await waitFor(() => expect(screen.getByText(/Consulta habilitada/i)).toBeInTheDocument());

    selectTab(/Defender/i);
    await waitFor(() => expect(screen.getByText(/^MpCmdRun executado$/)).toBeInTheDocument());

    selectTab(/Dependências/i);
    await waitFor(() => expect(screen.getByText(/Executáveis e imports/i)).toBeInTheDocument());

    selectTab(/Rede/i);
    await waitFor(() => expect(screen.getByText(/evento\(s\) suspeito\(s\)/i)).toBeInTheDocument());

    selectTab(/Arquivos/i);
    await waitFor(() => expect(screen.getByText(/Relatório JSON/i)).toBeInTheDocument());
  });

  it('mostra o scan em andamento depois de iniciar pela biblioteca', async () => {
    renderGames();

    await waitFor(() => expect(screen.getAllByText('ULTRAKILL').length).toBeGreaterThan(0));

    const library = screen.getByRole('region', { name: 'Jogos instalados' });
    fireEvent.click(within(library).getByRole('button', { name: /Plague Inc: Evolved/i }));
    fireEvent.click(within(library).getByRole('button', { name: /Escanear de novo/i }));

    await waitFor(() => expect(screen.getByText('Scans em andamento')).toBeInTheDocument(), { timeout: 3000 });
    expect(screen.getByText('em andamento')).toBeInTheDocument();
  });
});
