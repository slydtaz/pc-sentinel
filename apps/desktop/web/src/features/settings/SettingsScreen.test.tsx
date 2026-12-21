import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ToastProvider, TooltipProvider } from '../../components/ui';
import { SettingsProvider, ThemeProvider } from '../../app/providers';
import { SettingsScreen } from './SettingsScreen';

describe('SettingsScreen — VirusTotal', () => {
  it('permite redigitar chave ilegível mantendo o ID e confirma o salvamento', async () => {
    render(
      <ThemeProvider>
        <ToastProvider>
          <TooltipProvider>
            <SettingsProvider>
              <SettingsScreen appInfo={null} />
            </SettingsProvider>
          </TooltipProvider>
        </ToastProvider>
      </ThemeProvider>,
    );

    await waitFor(() => expect(screen.getByText('Conta reserva')).toBeInTheDocument());
    expect(screen.getByText('ilegível — re-digite')).toBeInTheDocument();

    const inputs = screen.getAllByLabelText('Digite novamente a chave');
    expect(inputs.length).toBeGreaterThanOrEqual(1);
    fireEvent.change(inputs[0], { target: { value: 'chave-redigitada-123' } });
    const buttons = screen.getAllByRole('button', { name: /Salvar chave novamente/i });
    expect(buttons[0]).toBeEnabled();
    fireEvent.click(buttons[0]);

    await waitFor(() => expect(screen.getByText('Chave protegida novamente')).toBeInTheDocument());
    expect(screen.getByText(/ID e cota preservados/)).toBeInTheDocument();
  });
});
