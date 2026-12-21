import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ToastProvider, TooltipProvider } from '../../components/ui';
import { TasksProvider, ThemeProvider } from '../../app/providers';
import { UpdatesScreen } from './UpdatesScreen';

function renderUpdates() {
  return render(
    <ThemeProvider>
      <ToastProvider>
        <TooltipProvider>
          <TasksProvider>
            <UpdatesScreen />
          </TasksProvider>
        </TooltipProvider>
      </ToastProvider>
    </ThemeProvider>,
  );
}

describe('UpdatesScreen', () => {
  it('mostra versões sem oferecer aplicação automática', async () => {
    renderUpdates();

    await waitFor(() => expect(screen.getAllByText('TronScript').length).toBeGreaterThan(0));

    expect(screen.getAllByText('sem aplicação nesta build').length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: /Baixar e aplicar/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Baixar e atualizar/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Esta build apenas verifica versões/i)).toBeInTheDocument();
  });

  it('verifica versões sem baixar nem aplicar nada', async () => {
    renderUpdates();

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Verificar agora/i })).toBeInTheDocument(),
    );
    fireEvent.click(screen.getByRole('button', { name: /Verificar agora/i }));

    await waitFor(() =>
      expect(screen.getByText(/nenhuma alteração foi aplicada/i)).toBeInTheDocument(),
    );
    expect(screen.getByText(/não baixa nem aplica atualizações/i)).toBeInTheDocument();
  });
});
