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
  it('baixa e aplica atualização do Tron após confirmação digitada', async () => {
    renderUpdates();

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Baixar e atualizar Tron v13\.0\.0/ })).toBeInTheDocument(),
    );

    const botao = screen.getByRole('button', { name: /Baixar e atualizar Tron v13\.0\.0/ });
    fireEvent.click(botao);

    await waitFor(() =>
      expect(screen.getByLabelText(/Digite CONFIRMAR para continuar/i)).toBeInTheDocument(),
    );

    const campo = screen.getByLabelText(/Digite CONFIRMAR para continuar/i);
    const aplicar = screen.getByRole('button', { name: /Baixar e aplicar/ });
    expect(aplicar).toBeDisabled();

    fireEvent.change(campo, { target: { value: 'CONFIRMAR' } });
    expect(aplicar).toBeEnabled();
    fireEvent.click(aplicar);

    await waitFor(() =>
      expect(screen.getByText('Aplicação de atualização ainda não conectada')).toBeInTheDocument(),
    );
  });
});
